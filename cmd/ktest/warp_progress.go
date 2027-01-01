package main

import (
	"bytes"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Nishef1/ktest/internal/aether"
)

var aetherScanLine = regexp.MustCompile(`scan mode=(\w+) ip=(\w+) candidates=(\d+).* budget=([0-9.]+s)`)

var aetherGatewayMarkers = []string{"selected MASQUE gateway ", "selected WireGuard endpoint ", "using forced peer ", "verifying cached gateway ", "verifying cached WireGuard endpoint "}

func aetherMilestone(line string) string {
	if m := aetherScanLine.FindStringSubmatch(line); m != nil {
		return "gateway scan: " + m[1] + " / " + m[2] + " / " + m[3] + " candidates / " + m[4] + " native budget"
	}
	for _, marker := range aetherGatewayMarkers {
		if _, rest, ok := strings.Cut(line, marker); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if endpoint, err := netip.ParseAddrPort(fields[0]); err == nil {
					return strings.TrimSpace(marker) + " " + endpoint.String() + "; HTTPS exit still unverified"
				}
			}
		}
	}
	if strings.Contains(line, "scan deadline reached with no gateway") || strings.Contains(line, "scan deadline reached with no endpoint") {
		return "native scan finished without a validated endpoint; remaining candidates are untested"
	}
	if aether.MASQUEScanFailed(line) {
		return "native scan found no usable MASQUE gateway; remaining candidates are untested"
	}
	return ""
}

type carrierBook struct {
	mu        sync.Mutex
	addresses []netip.Addr
}

var liveCarriers carrierBook

func (b *carrierBook) add(addresses ...netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, address := range addresses {
		b.addresses = slices.DeleteFunc(b.addresses, func(a netip.Addr) bool { return a == address })
		b.addresses = append(b.addresses, address)
	}
	b.addresses = b.addresses[max(0, len(b.addresses)-32):]
}

func (b *carrierBook) list() []netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.addresses)
}

func aetherGateway(line string) (netip.Addr, bool) {
	for _, marker := range append([]string{"using cloudflare edge "}, aetherGatewayMarkers...) {
		if _, rest, ok := strings.Cut(line, marker); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				if endpoint, err := netip.ParseAddrPort(fields[0]); err == nil {
					return endpoint.Addr(), true
				}
			}
		}
	}
	return netip.Addr{}, false
}

type aetherProgress struct {
	mu         sync.Mutex
	partial    []byte
	last       string
	show       func(string)
	scanFailed func()
}

func (w *aetherProgress) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.partial = append(w.partial, p...)
	for {
		i := bytes.IndexByte(w.partial, '\n')
		if i < 0 {
			break
		}
		line := string(w.partial[:i])
		stage := aetherMilestone(line)
		if address, ok := aetherGateway(line); ok {
			liveCarriers.add(address)
		}
		w.partial = w.partial[i+1:]
		if stage != "" && stage != w.last {
			w.last = stage
			w.show(stage)
		}
		if w.scanFailed != nil && aether.MASQUEScanFailed(line) {
			w.scanFailed()
			w.scanFailed = nil
		}
	}
	if len(w.partial) > 8192 {
		w.partial = nil
	}
	return len(p), nil
}

func (w *aetherProgress) stage() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}
