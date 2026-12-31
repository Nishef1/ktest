package smartproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

type Resolver func(ctx context.Context, host string) ([]string, error)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type DoHEndpoint struct {
	URL         string
	Accept      string
	Addr        string
	ServerName  string
	FrontSNI    string
	VerifyNames []string
	DialTLS     func(ctx context.Context) (net.Conn, error)
}

const dohIdleTimeout = 5 * time.Minute

var DefaultDoH = []DoHEndpoint{
	{URL: "https://dns.google/resolve", Addr: "8.8.8.8:443", ServerName: "8.8.8.8"},
	{URL: "https://dns.google/resolve", Addr: "8.8.4.4:443", ServerName: "8.8.4.4"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "1.1.1.1:443", ServerName: "1.1.1.1"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "1.0.0.1:443", ServerName: "1.0.0.1"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "104.16.248.249:443", ServerName: "cloudflare-dns.com"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "104.16.249.249:443", ServerName: "cloudflare-dns.com"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "1.1.1.1:443", ServerName: "cloudflare-dns.com"},
	{URL: "https://dns.google/resolve", Addr: "8.8.8.8:443", ServerName: "dns.google"},
	{URL: "https://dns.google/resolve", Addr: "8.8.4.4:443", ServerName: "dns.google"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "[2606:4700:4700::1111]:443", ServerName: "cloudflare-dns.com"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "[2606:4700:4700::1001]:443", ServerName: "cloudflare-dns.com"},
	{URL: "https://dns.google/resolve", Addr: "[2001:4860:4860::8888]:443", ServerName: "dns.google"},
	{URL: "https://dns.google/resolve", Addr: "8.8.8.8:443", ServerName: "dns.google", FrontSNI: "www.google.com", VerifyNames: []string{"dns.google"}},
	{URL: "https://dns.google/resolve", Addr: "8.8.4.4:443", ServerName: "dns.google", FrontSNI: "www.google.com", VerifyNames: []string{"dns.google"}},
	{URL: "https://dns.google/resolve"},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "1.1.1.1:443", ServerName: "cloudflare-dns.com", FrontSNI: "www.microsoft.com", VerifyNames: []string{"one.one.one.one"}},
	{URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json", Addr: "1.0.0.1:443", ServerName: "cloudflare-dns.com", FrontSNI: "www.microsoft.com", VerifyNames: []string{"one.one.one.one"}},
}

type dohAnswer struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

type lookupFunc func(ctx context.Context, host string) ([]string, time.Duration, error)

func cachedResolver(lookup lookupFunc, budget time.Duration) Resolver {
	type entry struct {
		ips     []string
		expires time.Time
	}
	type flight struct {
		done    chan struct{}
		cancel  context.CancelFunc
		waiters int
		ips     []string
		err     error
	}
	const maxCached = 4096
	const maxInflight = 256
	var mu sync.Mutex
	cache := map[string]entry{}
	inflight := map[string]*flight{}
	active := 0

	return func(ctx context.Context, host string) ([]string, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if net.ParseIP(host) != nil {
			return []string{host}, nil
		}
		mu.Lock()
		now := time.Now()
		if e, ok := cache[host]; ok {
			if now.Before(e.expires) {
				mu.Unlock()
				return e.ips, nil
			}
			delete(cache, host)
		}
		f := inflight[host]
		if f == nil {
			if active >= maxInflight {
				mu.Unlock()
				return nil, errors.New("DNS lookup capacity exhausted")
			}
			work, cancel := context.WithTimeout(context.Background(), budget)
			f = &flight{done: make(chan struct{}), cancel: cancel}
			inflight[host] = f
			active++
			go func(f *flight) {
				defer cancel()
				ips, ttl, err := lookup(work, host)
				mu.Lock()
				defer mu.Unlock()
				active--
				f.ips, f.err = ips, err
				if inflight[host] == f {
					delete(inflight, host)
					if err == nil && work.Err() == nil && ttl > 0 {
						now := time.Now()
						if len(cache) >= maxCached {
							for k, e := range cache {
								if !now.Before(e.expires) {
									delete(cache, k)
								}
							}
							if len(cache) >= maxCached {
								for k := range cache {
									delete(cache, k)
									break
								}
							}
						}
						cache[host] = entry{ips: ips, expires: now.Add(ttl)}
					}
				}
				close(f.done)
			}(f)
		}
		f.waiters++
		mu.Unlock()
		select {
		case <-f.done:
			return f.ips, f.err
		case <-ctx.Done():
			mu.Lock()
			f.waiters--
			if f.waiters == 0 && inflight[host] == f {
				delete(inflight, host)
				f.cancel()
			}
			mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

func dohEndpointOrder(endpoints []DoHEndpoint, preferred int) []int {
	order := make([]int, 0, len(endpoints))
	seen := make(map[string]bool)
	if preferred >= 0 && preferred < len(endpoints) {
		order = append(order, preferred)
		seen[endpoints[preferred].URL] = true
	}
	for i, ep := range endpoints {
		if i != preferred && !seen[ep.URL] {
			seen[ep.URL] = true
			order = append(order, i)
		}
	}
	for i := range endpoints {
		found := false
		for _, index := range order {
			if index == i {
				found = true
				break
			}
		}
		if !found {
			order = append(order, i)
		}
	}
	return order
}

func NewDoH(endpoints []DoHEndpoint, dial DialFunc, roots *x509.CertPool) Resolver {
	return NewDoHType(endpoints, dial, roots, "A")
}

func NewDoHType(endpoints []DoHEndpoint, dial DialFunc, roots *x509.CertPool, qtype string) Resolver {
	clients := make([]*http.Client, len(endpoints))
	for i, ep := range endpoints {
		clients[i] = newDoHClient(ep, dial, roots)
	}
	want := 1
	if qtype == "AAAA" {
		want = 28
	}
	query := func(ctx context.Context, i int, host string) ([]string, time.Duration, error) {
		ep := endpoints[i]
		u, err := url.Parse(ep.URL)
		if err != nil {
			return nil, 0, err
		}
		q := u.Query()
		q.Set("name", host)
		q.Set("type", qtype)
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, 0, err
		}
		accept := ep.Accept
		if accept == "" {
			accept = "application/dns-json"
		}
		req.Header.Set("Accept", accept)
		resp, err := clients[i].Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, 0, fmt.Errorf("DoH %s: HTTP %d", u.Host, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<16)+1))
		if err != nil {
			return nil, 0, err
		}
		if len(body) > 1<<16 {
			return nil, 0, errors.New("DoH response too large")
		}
		var ans dohAnswer
		if err := json.Unmarshal(body, &ans); err != nil {
			return nil, 0, err
		}
		if ans.Status != 0 {
			return nil, 0, fmt.Errorf("%s: DoH response status %d from %s", host, ans.Status, u.Host)
		}
		var out []string
		ttl := 300
		for _, a := range ans.Answer {
			ip := net.ParseIP(a.Data)
			if a.Type == 5 {
				ttl = min(ttl, max(0, a.TTL))
			}
			if a.Type == want && ip != nil && !Bogus(ip) && (ip.To4() != nil) == (want == 1) {
				out = append(out, a.Data)
				ttl = min(ttl, max(0, a.TTL))
			}
		}
		if len(out) == 0 {
			return nil, 0, fmt.Errorf("%s: no usable %s record from %s", host, qtype, u.Host)
		}
		if age, err := strconv.ParseInt(resp.Header.Get("Age"), 10, 64); err == nil && age > 0 {
			ttl = int(max(0, int64(ttl)-age))
		}
		return out, time.Duration(ttl) * time.Second, nil
	}
	var endpointMu sync.Mutex
	preferred := -1
	lookup := func(ctx context.Context, host string) ([]string, time.Duration, error) {
		if len(endpoints) == 0 {
			return nil, 0, errors.New("no DoH endpoint configured")
		}
		rctx, cancel := context.WithCancel(ctx)
		defer cancel()
		type res struct {
			index int
			ips   []string
			ttl   time.Duration
			err   error
		}
		ch := make(chan res, len(endpoints))
		endpointMu.Lock()
		first := preferred
		endpointMu.Unlock()
		order := dohEndpointOrder(endpoints, first)
		next, pending := 0, 0
		launch := func(n int) {
			for ; n != 0 && next < len(order); n-- {
				i := order[next]
				next++
				pending++
				go func() {
					ips, ttl, err := query(rctx, i, host)
					ch <- res{i, ips, ttl, err}
				}()
			}
		}
		launch(1)
		delay := 150 * time.Millisecond
		if first < 0 {
			delay = 75 * time.Millisecond
		}
		hedge := time.NewTimer(delay)
		defer hedge.Stop()
		expand := time.NewTimer(400 * time.Millisecond)
		defer expand.Stop()
		var last error
		for pending > 0 {
			select {
			case <-hedge.C:
				launch(2)
			case <-expand.C:
				launch(-1)
			case r := <-ch:
				pending--
				if r.err == nil {
					endpointMu.Lock()
					preferred = r.index
					endpointMu.Unlock()
					return r.ips, r.ttl, nil
				}
				last = r.err
				launch(1)
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
		}
		return nil, 0, last
	}
	return cachedResolver(lookup, 12*time.Second)
}

func newDoHClient(ep DoHEndpoint, dial DialFunc, roots *x509.CertPool) *http.Client {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: ep.ServerName}
	if ep.FrontSNI != "" {
		cfg.ServerName = ep.FrontSNI
		cfg.InsecureSkipVerify = true // replaced by verification of the real names
		names := append([]string{ep.ServerName}, ep.VerifyNames...)
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyAnyName(raw, names, roots)
		}
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ep.Addr != "" {
				addr = ep.Addr
			}
			return dial(ctx, network, addr)
		},
		TLSClientConfig: cfg, DialTLSContext: dialTLS(ep), ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 6 * time.Second, MaxIdleConns: 2,
		MaxIdleConnsPerHost: 2, MaxConnsPerHost: 4, IdleConnTimeout: dohIdleTimeout,
	}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("DoH redirects are not accepted") },
	}
}

func verifyAnyName(raw [][]byte, names []string, roots *x509.CertPool) error {
	if len(raw) == 0 {
		return errors.New("no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(raw))
	for _, r := range raw {
		c, err := x509.ParseCertificate(r)
		if err != nil {
			return err
		}
		certs = append(certs, c)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	var first error
	for _, n := range names {
		if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: n, Roots: roots, Intermediates: inter}); err == nil {
			return nil
		} else if first == nil {
			first = err
		}
	}
	return first
}

func dialTLS(ep DoHEndpoint) func(context.Context, string, string) (net.Conn, error) {
	if ep.DialTLS == nil {
		return nil
	}
	return func(ctx context.Context, _, _ string) (net.Conn, error) { return ep.DialTLS(ctx) }
}
