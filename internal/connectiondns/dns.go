// Package connectiondns holds the DNS bootstrap shared by KTest's CLI and
// Android. It uses the existing Go DoH, trusted resolver, and ECH components.
package connectiondns

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

// ECHEndpoint is the exact Cloudflare encrypted-ClientHello DNS bootstrap
// formerly declared in the terminal-only front diagnostics.
func ECHEndpoint() smartproxy.DoHEndpoint {
	f := front.New(front.Config{})
	return smartproxy.DoHEndpoint{
		URL: "https://cloudflare-dns.com/dns-query", Accept: "application/dns-json",
		DialTLS: func(ctx context.Context) (net.Conn, error) {
			return f.DialECH(ctx, "cloudflare-dns.com", []string{"http/1.1"})
		},
	}
}

// MobileResolvers uses the same trusted resolver implementation as the CLI.
// Aether's verified external exit is strict: both HTTPS DNS and ordinary
// lookups must avoid Android's system resolver. Balanced/Fast can use the
// normal desktop system-first fallback policy for nonprotected destinations.
func MobileResolvers(mode, exitSOCKS string) (smartproxy.Resolver, smartproxy.Resolver, error) {
	return MobileResolversWithCustom(mode, exitSOCKS, "")
}

// MobileResolversWithCustom uses a selected resolver directly in local modes
// and exclusively through the verified exit in strict modes.
func MobileResolversWithCustom(mode, exitSOCKS, customDNS string) (smartproxy.Resolver, smartproxy.Resolver, error) {
	return MobileResolversPolicy(mode, exitSOCKS, customDNS, false)
}

// MobileResolversPolicy can require encrypted, numerically bootstrapped
// DNS even in a local-first mode, without changing the underlying carrier.
func MobileResolversPolicy(mode, exitSOCKS, customDNS string, encryptedOnly bool) (smartproxy.Resolver, smartproxy.Resolver, error) {
	strict := mode == "aether" || mode == "psiphon" || mode == "tor"
	serverless := mode == "serverless"
	exitSOCKS = strings.TrimSpace(exitSOCKS)
	if serverless && exitSOCKS == "" {
		return nil, nil, errors.New("Serverless DNS requires its local Xray SOCKS route")
	}
	if serverless && strings.TrimSpace(customDNS) != "" {
		return nil, nil, errors.New("Serverless refuses an unrelated custom DNS override")
	}
	if strict && exitSOCKS == "" {
		return nil, nil, errors.New("strict exit-only DNS requires an external verified SOCKS5 path")
	}
	if serverless {
		// The pinned profile intercepts port 53 and owns the DNS strategy.
		// It intentionally blocks several public DoH destinations, so a
		// second Go DoH resolver inside it would defeat that strategy.
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return smartproxy.DialVia(ctx, exitSOCKS, "1.1.1.1", "53", 8*time.Second)
		}
		resolver, err := resolverForServer("1.1.1.1", "tcp", dial)
		if err != nil {
			return nil, nil, err
		}
		options := smartproxy.TrustedOptions{System: resolver.LookupIP}
		a := smartproxy.NewTrusted(options)
		options.IPv6 = true
		return a, smartproxy.NewTrusted(options), nil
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
		resolver, err := resolverForServer(customDNS, "", dial)
		if err != nil {
			return nil, nil, err
		}
		system = func(ctx context.Context, network, host string) ([]net.IP, error) {
			return resolver.LookupIP(ctx, network, host)
		}
	} else if strict || encryptedOnly {
		system = func(context.Context, string, string) ([]net.IP, error) {
			return nil, errors.New("system DNS disabled for protected DNS routes")
		}
	}
	options := smartproxy.TrustedOptions{
		System: system,
		DoH:    smartproxy.NewDoH(endpoints, dial, nil),
	}
	a := smartproxy.NewTrusted(options)
	options.DoH = smartproxy.NewDoHType(endpoints, dial, nil, "AAAA")
	options.IPv6 = true
	aaaa := smartproxy.NewTrusted(options)
	return a, aaaa, nil
}

// mobileResolverEndpoints keeps the supplied exit authoritative. An endpoint
// with a custom TLS dialer would otherwise ignore the SOCKS DialContext.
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

// MobilePacketDNS adds full wire DNS for SOCKS UDP/TUN without sending any
// plaintext query to Android's resolver. Strict modes stay inside their exit.
func MobilePacketDNS(mode, exitSOCKS string) (func(context.Context, []byte) ([]byte, error), func(), error) {
	return MobilePacketDNSWithCustom(mode, exitSOCKS, "")
}

// MobilePacketDNSWithCustom tries an explicitly selected DNS IP first for
// local and strict modes, then retains encrypted DoH fallback. A SOCKS
// upstream forces custom DNS over TCP through that exit. Strict modes require
// that exit and never fall back to a direct plaintext or system resolver.
func MobilePacketDNSWithCustom(mode, exitSOCKS, customDNS string) (func(context.Context, []byte) ([]byte, error), func(), error) {
	strict := mode == "aether" || mode == "psiphon" || mode == "tor"
	if mode == "serverless" && strings.TrimSpace(exitSOCKS) == "" {
		return nil, nil, errors.New("Serverless packet DNS requires its local Xray SOCKS route")
	}
	if mode == "serverless" && strings.TrimSpace(customDNS) != "" {
		return nil, nil, errors.New("Serverless packet DNS refuses a custom plaintext override")
	}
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
	if mode == "serverless" {
		// DNS-over-TCP to Xray's intercepted port 53, not to the ISP.
		exchange, err := NewCustomWireDNS("1.1.1.1", dial)
		if err != nil {
			return nil, nil, err
		}
		return exchange, func() {}, nil
	}
	exchange, closeIdle := smartproxy.NewWireDoH(PacketEndpoints(!strict && exitSOCKS == ""), dial, nil)
	if strings.TrimSpace(customDNS) == "" {
		return exchange, closeIdle, nil
	}
	customExchange, err := NewCustomWireDNS(customDNS, dial)
	if err != nil {
		closeIdle()
		return nil, nil, err
	}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		customCtx, cancel := context.WithTimeout(ctx, 2600*time.Millisecond)
		response, customErr := customExchange(customCtx, query)
		cancel()
		if customErr == nil {
			return response, nil
		}
		// An unreachable custom server must not disable the existing encrypted
		// resolver inventory; no plaintext fallback is added beyond the user's
		// explicit choice above.
		return exchange(ctx, query)
	}, closeIdle, nil
}

// PacketEndpoints is the wire-DNS endpoint policy shared by both clients.
// A direct ECH dial is opt-in and must never bypass a strict exit-only mode.
// AliDNS is an additional RFC 8484 resolver for HTTPS/SVCB records (including
// ECHConfigList). Pin its documented IPs to avoid needing DNS to find the
// resolver, while verifying the TLS certificate for dns.alidns.com.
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
