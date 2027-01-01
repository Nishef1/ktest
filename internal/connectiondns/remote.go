package connectiondns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

var extraRoots atomic.Pointer[x509.CertPool]

func SetRoots(pool *x509.CertPool) { extraRoots.Store(pool) }

func Roots() *x509.CertPool { return extraRoots.Load() }

func IsDoH(raw string) bool {
	return len(raw) > 8 && strings.EqualFold(raw[:8], "https://")
}

func NormalizeRemote(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !IsDoH(raw) {
		server, err := NormalizeServer(raw)
		if err != nil {
			return "", errors.New("use an IP address, IP:port or an https:// DNS address")
		}
		return server, nil
	}
	if len(raw) > 512 {
		return "", errors.New("the DNS address is too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("the https:// DNS address is not valid")
	}
	u.Scheme, u.Host = "https", strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/dns-query"
	}
	return u.String(), nil
}

func remoteEndpoints(raw string, throughExit bool) ([]smartproxy.DoHEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("invalid DNS over HTTPS address")
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	if net.ParseIP(host) != nil || throughExit {
		return []smartproxy.DoHEndpoint{{URL: raw}}, nil
	}
	var endpoints []smartproxy.DoHEndpoint
	seen := map[string]bool{}
	for _, ep := range smartproxy.DefaultDoH {
		known, err := url.Parse(ep.URL)
		if err != nil || known.Hostname() != host || port != "443" || ep.Addr == "" || ep.FrontSNI != "" || seen[ep.Addr+ep.ServerName] {
			continue
		}
		seen[ep.Addr+ep.ServerName] = true
		endpoints = append(endpoints, smartproxy.DoHEndpoint{URL: raw, Addr: ep.Addr, ServerName: ep.ServerName})
	}
	if len(endpoints) > 0 {
		return endpoints, nil
	}
	bootstrap := smartproxy.NewDoH(mobileResolverEndpoints(false, false), nil, nil)
	return []smartproxy.DoHEndpoint{{URL: raw, DialTLS: func(ctx context.Context) (net.Conn, error) {
		addresses, err := bootstrap(ctx, host)
		if err != nil {
			return nil, err
		}
		last := errors.New("the DNS server has no address")
		for _, address := range addresses {
			dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{
				ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: Roots(), NextProtos: []string{"http/1.1"},
			}}
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address, port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}}}, nil
}

func newRemoteExchange(raw string, dial smartproxy.DialFunc) (func(context.Context, []byte) ([]byte, error), func(), error) {
	if !IsDoH(raw) {
		exchange, err := NewCustomWireDNS(raw, dial)
		return exchange, func() {}, err
	}
	endpoints, err := remoteEndpoints(raw, dial != nil)
	if err != nil {
		return nil, nil, err
	}
	exchange, closeIdle := smartproxy.NewWireDoH(endpoints, dial, Roots())
	return exchange, closeIdle, nil
}

func lookupThrough(exchange func(context.Context, []byte) ([]byte, error)) func(context.Context, string, string) ([]net.IP, error) {
	return func(ctx context.Context, network, host string) ([]net.IP, error) {
		kinds := []uint16{dnsTypeA, dnsTypeAAAA}
		switch {
		case strings.HasSuffix(network, "4"):
			kinds = kinds[:1]
		case strings.HasSuffix(network, "6"):
			kinds = kinds[1:]
		}
		type answer struct {
			ips []net.IP
			err error
		}
		answers := make([]chan answer, len(kinds))
		for i, kind := range kinds {
			answers[i] = make(chan answer, 1)
			go func() {
				query, err := buildQuery(host, kind)
				if err != nil {
					answers[i] <- answer{err: err}
					return
				}
				response, err := exchange(ctx, query)
				if err != nil {
					answers[i] <- answer{err: err}
					return
				}
				var ips []net.IP
				for _, record := range answerRecords(response) {
					if record.kind == kind && (len(record.data) == net.IPv4len || len(record.data) == net.IPv6len) {
						ips = append(ips, net.IP(record.data))
					}
				}
				answers[i] <- answer{ips: ips}
			}()
		}
		var all []net.IP
		var last error
		for _, pending := range answers {
			got := <-pending
			all = append(all, got.ips...)
			if got.err != nil {
				last = got.err
			}
		}
		if len(all) > 0 {
			return all, nil
		}
		if last == nil {
			last = errors.New("the DNS server returned no address")
		}
		return nil, last
	}
}

func DirectLookup(server string) (func(context.Context, string, string) ([]netip.Addr, error), func(), error) {
	if server == "" {
		return net.DefaultResolver.LookupNetIP, func() {}, nil
	}
	exchange, closeIdle, err := newRemoteExchange(server, nil)
	if err != nil {
		return nil, nil, err
	}
	lookup := lookupThrough(exchange)
	return func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		ips, err := lookup(ctx, network, host)
		if err != nil {
			return nil, err
		}
		var out []netip.Addr
		for _, ip := range ips {
			if address, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, address.Unmap())
			}
		}
		return out, nil
	}, closeIdle, nil
}
