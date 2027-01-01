package connectiondns

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

func ECHEndpoint() smartproxy.DoHEndpoint {
	f := front.New(front.Config{})
	return smartproxy.DoHEndpoint{
		URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json",
		DialTLS: func(ctx context.Context) (net.Conn, error) {
			return f.DialECH(ctx, "cloudflare-dns.com", []string{"http/1.1"})
		},
	}
}

func MobileResolvers(mode, exitSOCKS string) (smartproxy.Resolver, smartproxy.Resolver, error) {
	return MobileResolversWithCustom(mode, exitSOCKS, "")
}

func MobileResolversWithCustom(mode, exitSOCKS, customDNS string) (smartproxy.Resolver, smartproxy.Resolver, error) {
	return MobileResolversPolicy(mode, exitSOCKS, customDNS, false)
}

func filteringDNS(raw string) bool {
	server, err := NormalizeServer(raw)
	return err == nil && (server == "94.140.14.14:53" || server == "94.140.15.15:53")
}

func MobileResolversPolicy(mode, exitSOCKS, customDNS string, encryptedOnly bool) (smartproxy.Resolver, smartproxy.Resolver, error) {
	strict := mode == "aether" || mode == "psiphon" || mode == "tor"
	exitSOCKS = strings.TrimSpace(exitSOCKS)
	if strict && exitSOCKS == "" {
		return nil, nil, errors.New("strict exit-only DNS requires an external verified SOCKS5 path")
	}
	var dial smartproxy.DialFunc
	if exitSOCKS != "" {
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return smartproxy.DialVia(ctx, exitSOCKS, host, port, 8*time.Second)
		}
	}
	endpoints := mobileResolverEndpoints(strict || exitSOCKS != "", encryptedOnly)
	var system func(context.Context, string, string) ([]net.IP, error)
	if strings.TrimSpace(customDNS) != "" {
		if IsDoH(customDNS) {
			exchange, _, err := newRemoteExchange(customDNS, dial)
			if err != nil {
				return nil, nil, err
			}
			system = lookupThrough(exchange)
		} else if resolver, err := resolverForServer(customDNS, "", dial); err != nil {
			return nil, nil, err
		} else {
			system = func(ctx context.Context, network, host string) ([]net.IP, error) {
				return resolver.LookupIP(ctx, network, host)
			}
		}
	} else if strict || encryptedOnly {
		system = func(context.Context, string, string) ([]net.IP, error) {
			return nil, errors.New("system DNS disabled for protected DNS routes")
		}
	}
	options := smartproxy.TrustedOptions{
		System: system,
		DoH:    smartproxy.NewDoH(endpoints, dial, Roots()),
	}
	options.Filtering = filteringDNS(customDNS)
	options.Forged = new(atomic.Bool)
	evasive := exitSOCKS == "" && !strict && !encryptedOnly
	if evasive {
		options.DoH = WithEvasiveLookup(options.DoH, false)
	}
	a := smartproxy.NewTrusted(options)
	options.DoH = smartproxy.NewDoHType(endpoints, dial, Roots(), "AAAA")
	if evasive {
		options.DoH = WithEvasiveLookup(options.DoH, true)
	}
	options.IPv6 = true
	aaaa := smartproxy.NewTrusted(options)
	return a, aaaa, nil
}

func mobileResolverEndpoints(throughExit, encryptedOnly bool) []smartproxy.DoHEndpoint {
	var endpoints []smartproxy.DoHEndpoint
	for _, ep := range smartproxy.DefaultDoH {
		if (throughExit || encryptedOnly) && (ep.Addr == "" || ep.DialTLS != nil) {
			continue
		}
		if encryptedOnly && ep.FrontSNI != "" {
			continue
		}
		endpoints = append(endpoints, ep)
	}
	if !throughExit && !encryptedOnly {
		endpoints = append(endpoints, ECHEndpoint())
	}
	return endpoints
}

func MobilePacketDNS(mode, exitSOCKS string) (func(context.Context, []byte) ([]byte, error), func(), error) {
	return MobilePacketDNSWithCustom(mode, exitSOCKS, "")
}

func MobilePacketDNSWithCustom(mode, exitSOCKS, customDNS string) (func(context.Context, []byte) ([]byte, error), func(), error) {
	strict := mode == "aether" || mode == "psiphon" || mode == "tor"
	exitSOCKS = strings.TrimSpace(exitSOCKS)
	if strict && exitSOCKS == "" {
		return nil, nil, errors.New("strict packet DNS requires a verified exit")
	}
	var dial smartproxy.DialFunc
	if exitSOCKS != "" {
		dial = func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return smartproxy.DialVia(ctx, exitSOCKS, host, port, 8*time.Second)
		}
	}
	exchange, closeIdle := smartproxy.NewWireDoH(PacketEndpoints(!strict && exitSOCKS == ""), dial, Roots())
	if !strict && exitSOCKS == "" {
		exchange = WithEvasiveExchange(exchange)
	}
	if strings.TrimSpace(customDNS) == "" {
		return exchange, closeIdle, nil
	}
	customExchange, closeCustom, err := newRemoteExchange(customDNS, dial)
	if err != nil {
		closeIdle()
		return nil, nil, err
	}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		customCtx, cancel := context.WithTimeout(ctx, 2600*time.Millisecond)
		response, customErr := customExchange(customCtx, query)
		cancel()
		if customErr == nil && !hijacked(response) {
			return response, nil
		}
		return exchange(ctx, query)
	}, func() { closeCustom(); closeIdle() }, nil
}

func PacketEndpoints(directECH bool) []smartproxy.DoHEndpoint {
	var endpoints []smartproxy.DoHEndpoint
	if directECH {
		endpoints = append(endpoints, ECHEndpoint())
	}
	for _, ep := range smartproxy.DefaultDoH {
		if ep.FrontSNI != "" || ep.Addr == "" {
			continue
		}
		if ep.URL == "https://dns.google/resolve" {
			ep.URL = "https://dns.google/dns-query"
		}
		endpoints = append(endpoints, ep)
	}
	endpoints = append(endpoints,
		smartproxy.DoHEndpoint{URL: "https://dns.adguard-dns.com/dns-query", Addr: "94.140.14.14:443", ServerName: "94.140.14.14"},
		smartproxy.DoHEndpoint{URL: "https://dns.opendns.com/dns-query", Addr: "208.67.222.222:443", ServerName: "208.67.222.222"},
		smartproxy.DoHEndpoint{
			URL:        "https://dns.alidns.com/dns-query",
			Addr:       "223.5.5.5:443",
			ServerName: "dns.alidns.com",
		},
		smartproxy.DoHEndpoint{
			URL:        "https://dns.alidns.com/dns-query",
			Addr:       "223.6.6.6:443",
			ServerName: "dns.alidns.com",
		},
	)
	return endpoints
}
