package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

type frontCheck struct {
	family  string
	site    string
	results []front.ProbeResult
}

func (c frontCheck) working() int {
	n := 0
	for _, r := range c.results {
		if r.Err == nil {
			n++
		}
	}
	return n
}

func probeFronts(ctx context.Context) []frontCheck {
	resolve := smartproxy.NewTrusted(smartproxy.TrustedOptions{DoH: smartproxy.NewDoH([]smartproxy.DoHEndpoint{echDoHEndpoint()}, nil, nil)})
	f := front.New(front.Config{Resolve: resolve, DialTimeout: 6 * time.Second})
	sites := []struct{ site, path string }{
		{"www.youtube.com", "/generate_204"},
		{"redirector.googlevideo.com", "/generate_204"},
		{"www.instagram.com", "/"},
		{"www.reddit.com", "/"},
		{"x.com", "/"},
	}
	out := make([]frontCheck, len(sites))
	var wg sync.WaitGroup
	for i, s := range sites {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := f.Probe(ctx, s.site, s.path)
			fam := ""
			if len(res) > 0 {
				fam = res[0].Family
			}
			out[i] = frontCheck{family: fam, site: s.site, results: res}
		}()
	}
	wg.Wait()
	return out
}

func printFronts(u *term, checks []frontCheck) {
	u.Println("")
	u.Println("  " + u.Bold("Domain fronting") + u.Dim(" → the page is requested under a different server name; no certificate needed to test"))
	anyOK := false
	for _, c := range checks {
		n := c.working()
		k := toneOK
		switch {
		case n == 0:
			k = toneFail
		case n < len(c.results):
			k = toneWarn
		}
		if n > 0 {
			anyOK = true
		}
		u.Line(k, "%-26s %d of %d fronts answer", c.family+" ("+c.site+")", n, len(c.results))
		for _, r := range c.results {
			if r.Err == nil {
				u.Note("%s  HTTP %d  %s", r.Front, r.Status, shortDur(r.Took))
			} else {
				u.Note("%s  %s", r.Front, frontErr(r.Err))
			}
		}
	}
	ca, trusted := loadFrontCA()
	switch {
	case ca != nil && trusted:
		u.Line(toneOK, "%-26s trusted by this system; Connect uses fronting", "ktest CA")
	case ca != nil:
		u.Line(toneWarn, "%-26s created but not trusted yet (`ktest ca -install`)", "ktest CA")
	case anyOK:
		u.Line(toneInfo, "%-26s not created. Optional fronting candidates exist; CA trust alone does not prove origin access", "ktest CA")
	default:
		u.Line(toneInfo, "%-26s not created (no front answered, so it would not help on this network)", "ktest CA")
	}
}

func frontErr(err error) string {
	msg := err.Error()
	stage := ""
	switch {
	case strings.HasPrefix(msg, "tcp connect"):
		stage = "tcp: "
	case strings.HasPrefix(msg, "handshake"):
		stage = "TLS handshake: "
	case strings.HasPrefix(msg, "address"):
		stage = "address: "
	}
	return stage + shortErr(err)
}

func echDoHEndpoint() smartproxy.DoHEndpoint {
	return connectiondns.ECHEndpoint()
}

func printECHDoH(ctx context.Context, u *term) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	began := time.Now()
	ips, err := smartproxy.NewDoH([]smartproxy.DoHEndpoint{echDoHEndpoint()}, nil, nil)(cctx, "www.youtube.com")
	if err != nil {
		u.Line(toneWarn, "%-26s no answer (%s)", "Encrypted DNS over ECH", frontErr(err))
		return
	}
	u.Line(toneOK, "%-26s www.youtube.com -> %s  %s", "Encrypted DNS over ECH", ips[0], shortDur(time.Since(began)))
}

type hostRow struct {
	conns, silent int
	up, down      int64
	front         string
	lastWarn      time.Time
}

type hostAggregate struct {
	mu   sync.Mutex
	rows map[string]*hostRow
}

func (h *hostAggregate) add(si front.SessionInfo) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.rows[si.Host]
	if r == nil {
		r = &hostRow{}
		h.rows[si.Host] = r
	}
	r.conns++
	r.up += si.Up
	r.down += si.Down
	r.front = si.Front
	if si.Up > 0 && si.Down == 0 {
		r.silent++
		if time.Since(r.lastWarn) > 30*time.Second {
			r.lastWarn = time.Now()
			return true
		}
	}
	return false
}

func (h *hostAggregate) problems() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	type kv struct {
		host string
		r    *hostRow
	}
	var bad []kv
	for host, r := range h.rows {
		if r.silent > 0 {
			bad = append(bad, kv{host, r})
		}
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].r.silent > bad[j].r.silent })
	var out []string
	for i, b := range bad {
		if i == 6 {
			break
		}
		out = append(out, fmt.Sprintf("fronted but silent: %s  %d of %d connections (via %s)", b.host, b.r.silent, b.r.conns, b.r.front))
	}
	return out
}
