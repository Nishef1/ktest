package egresscheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

func TransferSampleSize(deep bool, candidates int) int {
	if candidates <= 0 {
		return 0
	}
	size := 128 << 10
	if deep {
		size = 512 << 10
	}
	return min(size, (1<<20)/candidates)
}

func SampleTransfer(ctx context.Context, socks string, deep bool) (download, upload float64) {
	return SampleTransferBudget(ctx, socks, deep, 1)
}

func SampleTransferBudget(ctx context.Context, socks string, deep bool, candidates int) (download, upload float64) {
	if socks == "" || ctx.Err() != nil {
		return 0, 0
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return smartproxy.DialVia(ctx, socks, host, port, 4*time.Second)
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	size := TransferSampleSize(deep, candidates)
	if deep {
		client.Timeout = 12 * time.Second
	}
	return sampleTransfer(ctx, client, "https://speed.cloudflare.com", size)
}

func sampleTransfer(ctx context.Context, client *http.Client, base string, size int) (download, upload float64) {
	if client == nil || size <= 0 || size > 512<<10 || ctx.Err() != nil {
		return 0, 0
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", base, size), nil)
	if err != nil {
		return 0, 0
	}
	req.Header.Set("Accept-Encoding", "identity")
	started := time.Now()
	if resp, err := client.Do(req); err == nil {
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return 0, 0
		}
		n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(size)+1))
		resp.Body.Close()
		if readErr == nil && n == int64(size) {
			download = float64(n) / time.Since(started).Seconds()
		}
	}
	if ctx.Err() != nil {
		return download, 0
	}
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		return download, 0
	}
	written := make(chan error, 1)
	trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		select {
		case written <- info.Err:
		default:
		}
	}}
	req, err = http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, fmt.Sprintf("%s/__up?bytes=%d", base, size), bytes.NewReader(payload))
	if err != nil {
		return download, 0
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	started = time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return download, 0
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4097))
	if err != nil || n > 4096 || resp.StatusCode != http.StatusOK || ctx.Err() != nil {
		return download, 0
	}
	select {
	case err := <-written:
		if err == nil {
			upload = float64(size) / time.Since(started).Seconds()
		}
	default:
	}
	return download, upload
}
