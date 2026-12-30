package front

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync"
	"time"
)

func dummyECHConfig(public string) []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return echConfigList(public, key)
}

func echConfigList(public string, key []byte) []byte {
	id := make([]byte, 1)
	_, _ = rand.Read(id)
	var c []byte
	c = append(c, id[0])
	c = binary.BigEndian.AppendUint16(c, 0x0020)
	c = binary.BigEndian.AppendUint16(c, uint16(len(key)))
	c = append(c, key...)
	c = binary.BigEndian.AppendUint16(c, 4)
	c = binary.BigEndian.AppendUint16(c, 1)
	c = binary.BigEndian.AppendUint16(c, 1)
	c = append(c, 64)
	c = append(c, byte(len(public)))
	c = append(c, public...)
	c = binary.BigEndian.AppendUint16(c, 0)
	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(c)))
	cfg = append(cfg, c...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(cfg)))
	return append(list, cfg...)
}

const echTTL = time.Hour

type echEntry struct {
	list     []byte
	accepted time.Time
}

func (f *Fronter) echConfig(public string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.ech[public]
	if !ok || time.Since(e.accepted) > echTTL {
		delete(f.ech, public)
		return nil
	}
	return e.list
}

func (f *Fronter) storeECH(public string, list []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ech == nil {
		f.ech = map[string]echEntry{}
	}
	f.ech[public] = echEntry{list: list, accepted: time.Now()}
}

func (f *Fronter) forgetECH(public string, list []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.ech[public]; ok && string(e.list) == string(list) {
		delete(f.ech, public)
	}
}

func (f *Fronter) tryECH(ctx context.Context, fr Front, name string, protos []string, connect func() (net.Conn, error)) (net.Conn, error) {
	list := f.echConfig(fr.ECH)
	if list == nil {
		list = dummyECHConfig(fr.ECH)
	}
	for round := 0; ; round++ {
		raw, err := connect()
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		c := tls.Client(raw, &tls.Config{
			ServerName:                     name,
			EncryptedClientHelloConfigList: list,
			MinVersion:                     tls.VersionTLS13,
			NextProtos:                     protos,
			RootCAs:                        f.cfg.Roots,
		})
		err = c.HandshakeContext(ctx)
		if !stop() {
			_ = raw.Close()
			return nil, context.Canceled
		}
		if err == nil {
			st := c.ConnectionState()
			switch {
			case !st.ECHAccepted:
				_ = raw.Close()
				f.forgetECH(fr.ECH, list)
				return nil, errors.New("the edge did not accept Encrypted Client Hello")
			case len(protos) == 1 && st.NegotiatedProtocol != protos[0] && !noALPNIsHTTP1(protos, st.NegotiatedProtocol):
				_ = raw.Close()
				return nil, fmt.Errorf("edge chose %q instead of %q", st.NegotiatedProtocol, protos[0])
			}
			f.storeECH(fr.ECH, list)
			return c, nil
		}
		_ = raw.Close()
		var rej *tls.ECHRejectionError
		// RFC 9849: never accept a second retry_config after the retry.
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 && round == 0 {
			f.forgetECH(fr.ECH, list)
			list = rej.RetryConfigList
			continue
		}
		return nil, fmt.Errorf("handshake: %w", err)
	}
}

func shuffled(s []string) []string {
	out := append([]string(nil), s...)
	mrand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// The bootstrap result is shared by every automatic caller for a while.
// Reports from 2026-10-21 describe both filtering of UDP DNS HTTPS-record
// queries and blocking the visible cloudflare-ech.com SNI on at least one
// network. This bootstrap is DNS-independent, not SNI-independent: the public
// name remains visible in the outer ClientHello. Cache definite outcomes so a
// failed bootstrap does not cost every connection another handshake; a caller's
// own deadline expiring says nothing about the network.
const (
	echBootstrapOK   = 10 * time.Minute
	echBootstrapFail = 5 * time.Minute
)

var echBootstrap struct {
	sync.Mutex
	config   []byte
	edge     string
	err      error
	at       time.Time
	inflight chan struct{}
	fetch    func(context.Context) ([]byte, string, error)
}

const echBootstrapBudget = 16 * time.Second

func SharedCloudflareECH(ctx context.Context) ([]byte, string, error) {
	echBootstrap.Lock()
	age := time.Since(echBootstrap.at)
	if echBootstrap.config != nil && age < echBootstrapOK {
		defer echBootstrap.Unlock()
		return echBootstrap.config, echBootstrap.edge, nil
	}
	if echBootstrap.err != nil && age < echBootstrapFail {
		defer echBootstrap.Unlock()
		return nil, "", fmt.Errorf("ECH bootstrap failed %s ago (not retried yet): %w", age.Round(time.Second), echBootstrap.err)
	}
	if echBootstrap.inflight == nil {
		done := make(chan struct{})
		echBootstrap.inflight = done
		fetch := echBootstrap.fetch
		if fetch == nil {
			fetch = FetchCloudflareECH
		}
		go func() {
			fctx, cancel := context.WithTimeout(context.Background(), echBootstrapBudget)
			config, edge, err := fetch(fctx)
			cancel()
			echBootstrap.Lock()
			echBootstrap.config, echBootstrap.edge, echBootstrap.err, echBootstrap.at = config, edge, err, time.Now()
			echBootstrap.inflight = nil
			echBootstrap.Unlock()
			close(done)
		}()
	}
	done := echBootstrap.inflight
	echBootstrap.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	echBootstrap.Lock()
	defer echBootstrap.Unlock()
	if echBootstrap.config != nil {
		return echBootstrap.config, echBootstrap.edge, nil
	}
	return nil, "", echBootstrap.err
}

func FetchCloudflareECH(ctx context.Context) ([]byte, string, error) {
	var hints []string
	for _, f := range DefaultFamilies() {
		if f.Name == "cloudflare" {
			hints = f.Hints
		}
	}
	var last error
	for i, ip := range shuffled(hints) {
		if i == 3 {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		raw, err := (&net.Dialer{}).DialContext(cctx, "tcp", net.JoinHostPort(ip, "443"))
		if err != nil {
			cancel()
			last = err
			continue
		}
		c := tls.Client(raw, &tls.Config{
			ServerName:                     "api.cloudflareclient.com",
			EncryptedClientHelloConfigList: dummyECHConfig(CloudflareECH),
			MinVersion:                     tls.VersionTLS13,
		})
		err = c.HandshakeContext(cctx)
		cancel()
		_ = raw.Close()
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
			return rej.RetryConfigList, ip, nil
		}
		last = fmt.Errorf("%s: %v", ip, err)
	}
	if last == nil {
		last = errors.New("no Cloudflare address to ask")
	}
	return nil, "", last
}

func (f *Fronter) DialECH(ctx context.Context, name string, protos []string) (net.Conn, error) {
	var hints []string
	for _, fam := range f.cfg.Families {
		if fam.Name == "cloudflare" {
			hints = shuffled(fam.Hints)
		}
	}
	if len(hints) == 0 {
		return nil, errors.New("no Cloudflare addresses configured")
	}
	connect := func() (net.Conn, error) { return f.dialAny(ctx, hints) }
	return f.tryECH(ctx, Front{ECH: CloudflareECH}, name, protos, connect)
}
