package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/splitpreset"
	"github.com/Nishef1/ktest/internal/systemtun"
)

// tunnel is the system-wide mode: a Wintun adapter (sing-box) takes every TCP
// connection of every application on this PC and hands it, by host name, to the
// Connect proxy, which carries it over whichever path works. It runs only while
// Connect runs; stopping Connect stops it and Windows restores its routes.
type tunnel struct {
	cancel      context.CancelFunc
	done        chan struct{}
	restore     func()
	restoreOnce sync.Once
	logs        *tailBuffer
	summary     string
}

// startTunnel brings the tunnel up in front of the proxy on socksPort and
// verifies it with a real system-routed request. If nothing gets through it
// stops again at once, so a failed attempt never leaves the PC without network.
// udp carries non-DNS UDP into the proxy (see systemtun.Options.UDP).
func startTunnel(ctx context.Context, base string, socksPort int, verbose bool, udp bool, t *term, family ...string) *tunnel {
	destinationFamily := "both"
	if len(family) > 0 && family[0] != "" {
		destinationFamily = family[0]
	}
	return startTunnelWithBypass(ctx, base, socksPort, verbose, udp, t, destinationFamily, "", "", "", false, false, false)
}

func splitBypass(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}

func startTunnelWithBypass(ctx context.Context, base string, socksPort int, verbose bool, udp bool, t *term, destinationFamily, apps, domains, cidrs string, disableLAN, strictDNS, plainDNS bool, routingJSON ...string) *tunnel {
	var routing systemtun.RoutingRules
	if len(routingJSON) > 0 {
		var err error
		routing, err = systemtun.ParseRoutingRules(routingJSON[0])
		if err == nil {
			err = routing.Validate(splitBypass(apps), splitBypass(domains), splitBypass(cidrs))
		}
		if err != nil {
			t.Line(toneWarn, "Invalid routing policy: %v", err)
			return nil
		}
	}
	if !systemtun.IsAdmin() {
		t.Line(toneWarn, "The system-wide tunnel needs Administrator; it was not started.")
		t.Note("Choose Whole PC coverage in menu 7, then a policy (1-4, 6), or run `ktest connect -mode <policy> -tun` as Administrator.")
		return nil
	}
	if strings.Contains(domains, splitpreset.Marker) {
		if err := splitpreset.LoadIranCache(base); err != nil {
			t.Note("Iran rules cache unavailable: %v", err)
		}
	}
	step := t.Progress("Starting the system-wide tunnel", 3)
	nic, dns, err := systemtun.PhysicalNetwork(ctx)
	if err != nil {
		step.Finish(toneFail, err.Error())
		return nil
	}
	step.Set(1, "interface "+nic)
	exe, _ := os.Executable()
	coreDir, err := filepath.Abs(filepath.Join(base, "cores"))
	if err != nil {
		step.Finish(toneFail, "cannot identify bundled helper paths: "+err.Error())
		return nil
	}
	direct := []string{
		exe,
		filepath.Join(coreDir, "xray.exe"),
		filepath.Join(coreDir, "ciadpi.exe"),
	}
	// Both the legacy core and the versioned Aether generation may run
	// (KTEST_AETHER_USE_LEGACY selects the old one); each must bypass the TUN
	// or its own WARP traffic would loop back into it.
	for _, dir := range []string{coreDir, filepath.Join(coreDir, "aether-versions", aetherVersion)} {
		direct = append(direct,
			filepath.Join(dir, "aether.exe"),
			filepath.Join(dir, "pt", "psiphon-tunnel-core.exe"),
			filepath.Join(dir, "pt", "lyrebird.exe"))
	}
	logs := &tailBuffer{max: 4096}
	if verbose {
		logs.tee = os.Stderr
	}
	// The proxy's own name lookups must leave on the real network. Go would
	// otherwise ask the TUN adapter's resolver once Windows prefers it.
	restore := pinSystemDNS(dns)
	tctx, cancel := context.WithCancel(ctx)
	opts := systemtun.Options{
		SocksPort: socksPort, PhysicalNIC: nic, DirectProcessPaths: direct, UDP: udp, DestinationFamily: destinationFamily,
		BypassProcessPaths: splitBypass(apps), BypassDomains: splitBypass(domains), BypassCIDRs: splitBypass(cidrs),
		DisableLANBypass: disableLAN, StrictDNS: strictDNS, PlainDNS: plainDNS, Routing: routing,
	}
	tn := &tunnel{cancel: cancel, done: make(chan struct{}), restore: restore, logs: logs, summary: tunnelSummary(opts)}
	go func() {
		defer close(tn.done)
		defer cancel()
		// A native sing-box crash can end the TUN before Connect stops.
		// Restore the original Go resolver as soon as the tunnel exits.
		defer tn.restoreDNS()
		err := systemtun.StartSystem(tctx, coreDir, opts, logs)
		if err != nil && tctx.Err() == nil {
			logs.Write([]byte(err.Error() + "\n"))
		}
	}()
	rctx, readyCancel := context.WithTimeout(tctx, 10*time.Second)
	err = waitTunnelReady(rctx, tn.done, func() bool {
		nic, err := net.InterfaceByName("ktest-tun")
		return err == nil && nic.Flags&net.FlagUp != 0
	})
	readyCancel()
	if err != nil {
		if ctx.Err() == nil {
			step.Finish(toneFail, "TUN adapter unavailable: "+err.Error())
			if detail := logs.lastLine(); detail != "" {
				t.Note("%s", trimDetail(detail))
			}
		}
		tn.stop(t)
		return nil
	}
	step.Set(2, "adapter up")
	if routing.Default == "block" || routing.Default == "direct" {
		step.Finish(toneWarn, "Adapter running with custom default route; tunnel reachability not verified")
		t.Note("Default %s; rules apply only while the adapter runs.", routing.Default)
		return tn
	}
	// ktest itself is exempt from the tunnel, so its own requests would test the
	// plain network. A separate process (curl.exe, part of Windows) goes through
	// the real system route: Windows DNS, the fake address, the adapter, the proxy.
	vctx, vcancel := context.WithTimeout(tctx, 25*time.Second)
	results := systemRouteProbe(vctx)
	vcancel()
	if tctx.Err() != nil {
		if ctx.Err() == nil {
			step.Finish(toneFail, "TUN process ended during verification")
		}
		tn.stop(t)
		return nil
	}
	pass := 0
	for _, r := range results {
		if r.ok {
			pass++
		}
	}
	step.Set(3, "")
	if ctx.Err() != nil {
		tn.stop(t)
		return nil
	}
	if pass == 0 {
		step.Finish(toneFail, "no site was reachable through the tunnel; stopped")
		for _, r := range results {
			t.Note("%s: %s", r.url, r.detail)
		}
		for _, l := range logs.lastLines(5) {
			t.Note("sing-box: %s", trimDetail(l))
		}
		tn.stop(t)
		return nil
	}
	step.Finish(toneOK, "System HTTPS route verified")
	t.Note("%s", tn.summary)
	for _, r := range results {
		t.Note("%s: %s", r.url, r.detail)
	}
	return tn
}

func (tn *tunnel) active() bool {
	if tn == nil {
		return false
	}
	select {
	case <-tn.done:
		return false
	default:
		return true
	}
}

func tunnelSummary(o systemtun.Options) string {
	family := o.DestinationFamily
	if family == "" {
		family = "both"
	}
	dns := "DNS captured; Go resolver"
	if o.PlainDNS {
		dns = "DNS captured; local default"
	}
	route := "standard route"
	if o.StrictDNS || family != "both" {
		route = "strict route"
	}
	udp := "UDP rejected by default"
	if o.UDP {
		udp = "UDP forwarding configured"
	}
	return fmt.Sprintf("sing-box / %s · %s · %s · %s · %s", systemtun.SystemStack, family, dns, route, udp)
}

// Observe readiness rather than imposing five seconds on every startup.
// Successful adapter creation is followed by the real system-route probe.
func waitTunnelReady(ctx context.Context, done <-chan struct{}, ready func() bool) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return fmt.Errorf("tunnel process ended")
		default:
		}
		if ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return fmt.Errorf("tunnel process ended")
		case <-tick.C:
		}
	}
}

// stop ends the tunnel, waits for Windows to get its routes back and restores
// the resolver.
func (tn *tunnel) stop(t *term) {
	if tn == nil {
		return
	}
	tn.cancel()
	select {
	case <-tn.done:
	case <-time.After(12 * time.Second):
		t.Line(toneWarn, "The tunnel did not confirm its shutdown. If the network does not recover, disable and re-enable the adapter.")
	}
	tn.restoreDNS()
}

func (tn *tunnel) restoreDNS() {
	if tn != nil {
		tn.restoreOnce.Do(tn.restore)
	}
}

// pinSystemDNS makes this process resolve names through the given servers (the
// real network's own) with Go's resolver, and returns the function that undoes
// it. Names the proxy resolves itself must not depend on what the tunnel does
// to the system resolver.
func pinSystemDNS(servers []string) func() {
	old := net.DefaultResolver
	if len(servers) == 0 {
		return func() {}
	}
	var n atomic.Uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			s := servers[int(n.Add(1))%len(servers)]
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(s, "53"))
		},
	}
	return func() { net.DefaultResolver = old }
}

// routeResult is one request made through the system route.
type routeResult struct {
	url    string
	ok     bool
	detail string
}

// systemRouteProbe fetches two small pages with curl.exe, a process that is not
// exempt from the tunnel, so the request takes the whole system path.
func systemRouteProbe(ctx context.Context) []routeResult {
	curl, err := exec.LookPath("curl.exe")
	if err != nil {
		return []routeResult{{url: "curl.exe", detail: "not found, cannot test the system route"}}
	}
	urls := []string{"https://www.google.com/generate_204", "https://www.youtube.com/generate_204"}
	return systemRouteProbeWith(ctx, urls, func(ctx context.Context, u string) routeResult {
		b, err := exec.CommandContext(ctx, curl, "-q", "--noproxy", "*", "-s", "-o", "NUL", "-m", "9", "--ssl-no-revoke", "-w", "%{http_code}|%{local_ip}", u).CombinedOutput()
		return parseSystemRouteResult(u, string(b), err)
	})
}

func systemRouteProbeWith(ctx context.Context, urls []string, probe func(context.Context, string) routeResult) []routeResult {
	// One valid system-route proof is sufficient. Cancel the slower sibling
	// immediately, but join both workers so no curl process survives startup.
	probeCtx, stop := context.WithCancel(ctx)
	defer stop()
	out := make([]routeResult, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		out[i] = routeResult{url: u, detail: "not started"}
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(probeCtx, 20*time.Second)
			defer cancel()
			for attempt := 0; attempt < 2; attempt++ {
				if cctx.Err() != nil {
					return
				}
				r := probe(cctx, u)
				out[i] = r
				if r.ok {
					stop()
					return
				}
				if cctx.Err() != nil {
					if ctx.Err() == nil && probeCtx.Err() != nil {
						out[i].detail = "not needed after another system route verified"
					}
					return
				}
				if attempt == 0 {
					select {
					case <-cctx.Done():
						if ctx.Err() == nil && probeCtx.Err() != nil {
							out[i].detail = "not needed after another system route verified"
						}
						return
					case <-time.After(250 * time.Millisecond):
					}
				}
			}
		}()
	}
	wg.Wait()
	return out
}

// A public site answering on the physical NIC must not count as TUN proof.
// curl reports the source address selected by Windows, which must be one of
// the adapter's configured subnets. Ignore environment HTTP proxies above.
func parseSystemRouteResult(url, output string, err error) routeResult {
	r := routeResult{url: url}
	if err != nil {
		r.detail = "failed (" + err.Error() + ") " + strings.TrimSpace(output)
		return r
	}
	parts := strings.Split(strings.TrimSpace(output), "|")
	if len(parts) != 2 {
		r.detail = "unrecognized route probe: " + strings.TrimSpace(output)
		return r
	}
	ip := net.ParseIP(parts[1])
	_, v4, _ := net.ParseCIDR("172.19.0.0/30")
	_, v6, _ := net.ParseCIDR("fdfe:dcba:9876::/126")
	tunneled := ip != nil && (v4.Contains(ip) || v6.Contains(ip))
	r.ok = (parts[0] == "204" || parts[0] == "200") && tunneled
	r.detail = "HTTP " + parts[0] + " · source " + parts[1]
	if !tunneled {
		r.detail += " (TUN route not confirmed)"
	}
	return r
}
