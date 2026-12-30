package smartproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

func Bogus(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] >= 240:
			return true
		case v4[0] == 100 && v4[1]&0xC0 == 64:
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 2, v4[0] == 198 && v4[1] == 51 && v4[2] == 100, v4[0] == 203 && v4[1] == 0 && v4[2] == 113:
			return true
		}
	}
	return false
}

var ErrPoisoned = errors.New("system DNS answered with private or reserved addresses only (poisoned)")

var ErrFiltered = errors.New("blocked by the selected DNS filter")

var googleFamily = []string{
	"youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
	"googleusercontent.com", "gstatic.com", "googleapis.com", "google.com",
	"youtube-nocookie.com", "withgoogle.com",
}

func inGoogleFamily(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range googleFamily {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

type TrustedOptions struct {
	Filtering     bool
	System        func(ctx context.Context, network, host string) ([]net.IP, error)
	DoH           Resolver
	DoHGeneration func() uint64
	IPv6          bool
	Logf          func(format string, args ...any)
}

func NewTrusted(o TrustedOptions) Resolver {
	network := "ip4"
	if o.IPv6 {
		network = "ip6"
	}
	system := o.System
	if system == nil {
		system = func(ctx context.Context, network, host string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIP(ctx, network, host)
			return addrs, err
		}
	}
	logf := func(f string, a ...any) {
		if o.Logf != nil {
			o.Logf(f, a...)
		}
	}
	good := func(ips []net.IP) []string {
		var out []string
		for _, ip := range ips {
			if !Bogus(ip) {
				out = append(out, ip.String())
			}
		}
		return out
	}
	var (
		bmu           sync.Mutex
		dohFails      int
		dohOffUntil   time.Time
		dohGeneration uint64
	)
	dohAllowed := func() (bool, uint64) {
		generation := uint64(0)
		if o.DoHGeneration != nil {
			generation = o.DoHGeneration()
		}
		bmu.Lock()
		defer bmu.Unlock()
		if generation != dohGeneration {
			dohGeneration, dohFails, dohOffUntil = generation, 0, time.Time{}
		}
		return time.Now().After(dohOffUntil), generation
	}
	dohResult := func(generation uint64, ok bool) {
		bmu.Lock()
		defer bmu.Unlock()
		if generation != dohGeneration {
			return
		}
		if ok {
			dohFails = 0
			return
		}
		if dohFails++; dohFails >= 3 {
			dohFails, dohOffUntil = 0, time.Now().Add(5*time.Minute)
			logf("encrypted DNS keeps failing here; skipping it for 5 minutes")
		}
	}
	lookup := func(ctx context.Context, host string) ([]string, time.Duration, error) {
		sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := system(sctx, network, host)
		cancel()
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if ok := good(ips); err == nil && len(ok) > 0 {
			return ok, 5 * time.Minute, nil
		}
		poisoned := err == nil && len(ips) > 0
		if o.Filtering && poisoned && !slices.ContainsFunc(ips, func(ip net.IP) bool { return !ip.IsUnspecified() && !ip.IsLoopback() }) {
			return nil, 0, ErrFiltered
		}
		if poisoned {
			logf("%s: %v (%s)", host, ErrPoisoned, ips[0])
		}
		allowed, generation := dohAllowed()
		if o.DoH != nil && (allowed || poisoned) {
			got, derr := o.DoH(ctx, host)
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, 0, ctx.Err()
			}
			dohResult(generation, derr == nil && len(got) > 0)
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			if derr == nil && len(got) > 0 {
				return got, 0, nil
			}
			if derr != nil {
				logf("%s: encrypted DNS failed: %v", host, derr)
			}
		}
		if inGoogleFamily(host) {
			sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			stand, serr := system(sctx, network, "www.google.com")
			cancel()
			if ok := good(stand); serr == nil && len(ok) > 0 {
				logf("%s: using the address of www.google.com (Google front ends serve this name)", host)
				return ok, time.Minute, nil
			}
		}
		if poisoned {
			return nil, 0, ErrPoisoned
		}
		if err == nil {
			err = fmt.Errorf("%s: no usable address", host)
		}
		return nil, 0, err
	}
	return cachedResolver(lookup, 15*time.Second)
}
