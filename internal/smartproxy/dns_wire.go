package smartproxy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

func NewWireDoH(endpoints []DoHEndpoint, dial DialFunc, roots *x509.CertPool) (
	exchange func(context.Context, []byte) ([]byte, error), closeIdle func(),
) {
	clients := make([]*http.Client, len(endpoints))
	for i, ep := range endpoints {
		clients[i] = newDoHClient(ep, dial, roots)
	}
	closeIdle = func() {
		for _, client := range clients {
			client.CloseIdleConnections()
		}
	}
	var preferred atomic.Int64
	preferred.Store(-1)
	exchange = func(ctx context.Context, query []byte) ([]byte, error) {
		questionEnd, err := dnsQuestionEnd(query)
		if err != nil || query[2]&0x80 != 0 || query[2]&0x78 != 0 {
			return nil, errors.New("invalid DNS query")
		}
		if len(endpoints) == 0 {
			return nil, errors.New("no wire DoH endpoint configured")
		}
		query = bytes.Clone(query)
		working, cancel := context.WithCancel(ctx)
		defer cancel()
		queryOne := func(i int, ep DoHEndpoint) ([]byte, error) {
			u, err := url.Parse(ep.URL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return nil, errors.New("wire DoH requires HTTPS without credentials")
			}
			req, err := http.NewRequestWithContext(working, http.MethodPost, ep.URL, bytes.NewReader(query))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, err := clients[i].Do(req)
			if err != nil {
				return nil, err
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
			_ = resp.Body.Close()
			media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if readErr != nil || resp.StatusCode != http.StatusOK || media != "application/dns-message" {
				return nil, fmt.Errorf("wire DoH rejected response (HTTP %d, type %q)", resp.StatusCode, media)
			}
			end, err := dnsQuestionEnd(body)
			if err != nil || len(body) > 65535 || body[2]&0x80 == 0 || body[2]&0x78 != 0 ||
				!bytes.Equal(query[:2], body[:2]) || end != questionEnd || !bytes.Equal(query[12:questionEnd], body[12:end]) {
				return nil, errors.New("wire DoH returned a mismatched DNS response")
			}
			return body, nil
		}
		type result struct {
			index int
			body  []byte
			err   error
		}
		results := make(chan result, len(endpoints))
		first := int(preferred.Load())
		order := dohEndpointOrder(endpoints, first)
		next, pending := 0, 0
		launch := func() {
			if next >= len(endpoints) {
				return
			}
			i := order[next]
			next++
			pending++
			go func() {
				body, err := queryOne(i, endpoints[i])
				results <- result{i, body, err}
			}()
		}
		launch()
		var hedge <-chan time.Time
		if len(endpoints) > 1 {
			delay := 150 * time.Millisecond
			if first < 0 {
				delay = 75 * time.Millisecond
			}
			timer := time.NewTicker(delay)
			defer timer.Stop()
			hedge = timer.C
		}
		var last error
		var failureResponse []byte
		for pending > 0 {
			select {
			case <-working.Done():
				return nil, working.Err()
			case <-hedge:
				launch()
				if next >= len(endpoints) {
					hedge = nil
				}
			case found := <-results:
				pending--
				if found.err == nil {
					rcode := found.body[3] & 0x0f
					if rcode != 2 && rcode != 5 {
						preferred.Store(int64(found.index))
						return found.body, nil
					}
					failureResponse = found.body
					found.err = fmt.Errorf("DNS resolver returned status %d", rcode)
				}
				last = found.err
				launch()
			}
		}
		if failureResponse != nil {
			return failureResponse, nil
		}
		return nil, fmt.Errorf("encrypted packet DNS unavailable: %w; resolver IP, TLS/SNI or protocol may be blocked; no plaintext fallback", last)
	}
	return exchange, closeIdle
}

func (p *Proxy) serveDNSStream(ctx context.Context, client net.Conn) {
	for {
		_ = client.SetDeadline(time.Now().Add(8 * time.Second))
		var size [2]byte
		if _, err := io.ReadFull(client, size[:]); err != nil {
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, err := io.ReadFull(client, query); err != nil {
			return
		}
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		response, err := p.cfg.ExchangeDNS(dctx, query)
		cancel()
		if err != nil || len(response) > 65535 {
			if err != nil && ctx.Err() == nil {
				p.emit(ctx, Event{Host: "DNS", Port: "53", Site: "DNS", Err: err.Error()})
			}
			return
		}
		p.learnDNS(response)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(response)))
		if _, err := client.Write(append(frame, response...)); err != nil {
			return
		}
	}
}

func dnsQuestionEnd(message []byte) (int, error) {
	if len(message) < 17 || len(message) > 65535 || binary.BigEndian.Uint16(message[4:6]) != 1 {
		return 0, errors.New("DNS must contain one question")
	}
	offset := 12
	for {
		if offset >= len(message) || offset-12 > 253 {
			return 0, errors.New("invalid DNS name")
		}
		length := int(message[offset])
		offset++
		if length == 0 {
			break
		}
		if length > 63 || offset+length > len(message) {
			return 0, errors.New("invalid DNS label")
		}
		offset += length
	}
	if offset+4 > len(message) {
		return 0, errors.New("truncated DNS question")
	}
	return offset + 4, nil
}
