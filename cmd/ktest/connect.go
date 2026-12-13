package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/dnscheck"
	"github.com/Nishef1/ktest/internal/edges"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/revive"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/splitpreset"
	"github.com/Nishef1/ktest/internal/systemtun"
	"github.com/Nishef1/ktest/internal/wstunnel"
)

const (
	connectListenDefault = "127.0.0.1:10800"
	connectHTTPDefault   = "127.0.0.1:10801"
	connectPort          = 10800
	connectHTTPPort      = 10801
	connectXrayBPort     = xrayPort // 10808
	connectXrayAPort     = 10811
	connectByeDPIBase    = 10812
)

// pathCore is one upstream core run side by side with the others.
type pathCore struct {
	name   string
	port   int
	launch launcher
	run    *runningCore
	logs   *tailBuffer
	// localDNS: the core resolves names with the system resolver.
	localDNS    bool
	localBypass bool // explicit ktest-managed, IP-preserving packet shaping
}

func xrayLauncher(base, variant string, port int, out io.Writer) (launcher, error) {
	core := filepath.Join(base, "cores")
	bin := filepath.Join(core, "xray")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	profile := filepath.Join(base, "profiles", "Serverless-for-Iran.json")
	for _, f := range []string{bin, profile} {
		if !fileOK(f) {
			return nil, fmt.Errorf("missing %s", f)
		}
	}
	return func(ctx context.Context, dns *dnscheck.Result) error {
		return revive.Run(ctx, revive.Config{XrayBinary: bin, Profile: profile, Variant: variant, AssetDir: core, Port: port, Output: out, DNS: dns})
	}, nil
}

func localXrayLauncher(base, variant string, port int, out io.Writer) (launcher, error) {
	core := filepath.Join(base, "cores")
	bin := filepath.Join(core, "xray")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if !fileOK(bin) {
		return nil, fmt.Errorf("missing %s", bin)
	}
	return func(ctx context.Context, _ *dnscheck.Result) error {
		return revive.RunLocalTCP(ctx, revive.Config{XrayBinary: bin, Variant: variant, AssetDir: core, Port: port, Output: out})
	}, nil
}

// connectOptions configures one connect session (CLI or menu). The defaults are
// the product; every field is for experiments.
type connectOptions struct {
	destinationFamily   string
	bypassApps          string
	bypassDomains       string
	iranDirect          bool
	bypassCIDRs         string
	splitRouting        string
	disableLANBypass    bool
	strictDNS           bool
	base                string
	mode                ConnectionMode
	listen              string
	strategies          int
	noXray              bool
	noSelf              bool
	noDoH               bool
	noDirect            bool
	noFront             bool
	noWarp              bool
	noHTTP              bool
	httpListen          string
	exitSocks           string
	windscribeCLI       string
	windscribeReconnect bool
	ws                  wsOptions
	tun                 bool
	cert                bool
	forceFront          bool
	stagger             time.Duration
	firstByte           time.Duration
	ready               time.Duration
	verbose             bool
	stopHint            string
	aetherMethod        string
	psiphonCountry      string
	aetherFingerprint   string
	masqueSNI           string
	aetherFragment      string
	aetherHandshakeVia  string
	aetherNAT64         string
	aetherOpener        string
	aetherGoolExitLoc   string
	aetherRouteOptions  string
	// carrierSource holds the anti-DPI routes that carry a Psiphon or Tor
	// core; the exit-only proxy of those modes has none of its own.
	carrierSource *smartproxy.Proxy
}

// A local MITM CA powers optional website fronting, not WARP/Aether tunnels.
// Suggesting its installation in strict exit-only modes grants unnecessary trust.
func frontingAllowed(mode ConnectionMode) bool {
	return !mode.exitOnly() && mode != ModeWindscribe
}

func defaultConnectOptions(base string) connectOptions {
	return connectOptions{
		base: base, mode: ModeBalanced, destinationFamily: "both", listen: connectListenDefault, httpListen: connectHTTPDefault, strategies: 12, windscribeReconnect: false,
		tun:        runtime.GOOS == "windows",
		iranDirect: runtime.GOOS == "windows",
		ws:         wsOptions{direct: true, sni: defaultWindscribeSNIs},
		stagger:    250 * time.Millisecond, firstByte: 5 * time.Second, ready: 30 * time.Second,
		stopHint: "Press Ctrl+C to disconnect",
	}
}

// connectFlagSet is shared by interactive and command-line preferences.
func connectFlagSet(o *connectOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.StringVar(&o.base, "base", o.base, "portable folder holding cores/ and profiles/")
	fs.StringVar(&o.destinationFamily, "ip-family", o.destinationFamily, "managed destination IP family: both, ipv4, ipv6 (no silent fallback)")
	fs.StringVar((*string)(&o.mode), "mode", string(o.mode), "balanced, fast, windscribe, windscribe-aether, aether, psiphon, tor")
	fs.StringVar(&o.windscribeCLI, "windscribe-cli", o.windscribeCLI, "absolute path to Windscribe desktop CLI (auto-detected on Windows)")
	fs.BoolVar(&o.windscribeReconnect, "windscribe-auto-reconnect", o.windscribeReconnect, "opt in to reconnecting Windscribe after confirmed disconnect (off by default; Windscribe normally manages its own retries)")
	fs.BoolVar(&o.ws.direct, "windscribe-wstunnel", o.ws.direct, "Windscribe mode: race WStunnel and Stealth straight to the Windscribe node with chosen SNIs")
	fs.StringVar(&o.ws.zapret, "windscribe-zapret", o.ws.zapret, "Windows Windscribe bridge: off, fake, split or combo; automatically use the app's requested node (Administrator)")
	fs.StringVar(&o.ws.sni, "windscribe-wstunnel-sni", o.ws.sni, "comma-separated TLS SNIs raced on the direct carriers")
	fs.StringVar(&o.ws.serverIP, "windscribe-wstunnel-ip", o.ws.serverIP, "explicit Windscribe WStunnel server IP (default: addresses advertised for the same node by Windscribe)")
	fs.StringVar(&o.ws.path, "windscribe-wstunnel-path", o.ws.path, "WStunnel path (default "+wstunnel.DefaultPath+")")
	fs.StringVar(&o.ws.cdnHost, "windscribe-cdn", o.ws.cdnHost, "your Cloudflare hostname whose proxied DNS record points at a Windscribe WStunnel IP; tried first")
	fs.StringVar(&o.ws.cdnSNI, "windscribe-cdn-sni", o.ws.cdnSNI, "TLS SNI for the CDN carrier (default: -windscribe-cdn)")
	fs.StringVar(&o.ws.cdnEdges, "windscribe-cdn-edge", o.ws.cdnEdges, "comma-separated CDN edge IPs (default: scan Cloudflare for edges that reach -windscribe-cdn)")
	fs.StringVar(&o.listen, "listen", o.listen, "loopback SOCKS5 address for your applications")
	fs.IntVar(&o.strategies, "strategies", o.strategies, "how many ByeDPI strategies from profiles/byedpi-strategies.txt to run (0 = none)")
	fs.BoolVar(&o.noXray, "no-xray", o.noXray, "do not run Xray profiles (including generated local TCP methods in Windscribe mode)")
	fs.BoolVar(&o.noSelf, "no-self", o.noSelf, "do not add ktest's built-in ClientHello cutting paths")
	fs.BoolVar(&o.noDoH, "no-doh", o.noDoH, "never use encrypted DNS (system DNS only)")
	fs.BoolVar(&o.noDirect, "no-direct", o.noDirect, "do not race the plain, uncut connection")
	fs.BoolVar(&o.noFront, "no-front", o.noFront, "do not use domain fronting even if the ktest CA is trusted")
	fs.BoolVar(&o.noWarp, "no-warp", o.noWarp, "do not start Aether's WARP/Psiphon exit search even if it is enabled")
	fs.StringVar(&o.psiphonCountry, "psiphon-country", o.psiphonCountry, "Psiphon exit country, two letters such as DE (default: Psiphon chooses)")
	fs.StringVar(&o.aetherMethod, "aether-method", o.aetherMethod, "auto, masque-h2, masque-h3, wireguard, gool-h2, gool-h3, wiw, mim-h2, mim-h3, psiphon, psiphon-cdn")
	fs.StringVar(&o.aetherFingerprint, "aether-fingerprint", o.aetherFingerprint, "MASQUE ClientHello (F&F fingerprint): auto (measured per network), chrome, firefox, semi-python or go")
	fs.StringVar(&o.masqueSNI, "masque-sni", o.masqueSNI, "MASQUE server name: auto (measured per network), a name, or comma-separated names to measure among")
	fs.StringVar(&o.aetherFragment, "aether-fragment", o.aetherFragment, "Aether TLS fragmentation: auto, off (also skips TCP TLS-hello exit-node masks), or size/delay such as 8-16/2-10")
	fs.StringVar(&o.aetherHandshakeVia, "aether-handshake-via", o.aetherHandshakeVia, "H3 IPv4 handshake helper: off or Psiphon country code, e.g. DE")
	fs.StringVar(&o.aetherNAT64, "aether-nat64", o.aetherNAT64, "Gool NAT64: auto, off, NL, GB, FI, US or a comma-separated country list")
	fs.StringVar(&o.aetherOpener, "aether-opener", o.aetherOpener, "H3 opener: auto, stun, quic-v2 or off")
	fs.StringVar(&o.aetherGoolExitLoc, "aether-gool-exit-loc", o.aetherGoolExitLoc, "Gool exit country: auto, NL,GB or !IR (Aether 2.5+)")
	fs.StringVar(&o.aetherRouteOptions, "aether-route-options", o.aetherRouteOptions, "Aether country and endpoint policy JSON (use Aether settings menu)")
	fs.BoolVar(&o.noHTTP, "no-http", o.noHTTP, "disable the local HTTP proxy for Windscribe")
	fs.StringVar(&o.httpListen, "http-listen", o.httpListen, "loopback HTTP proxy for Windscribe Proxy Settings")
	fs.StringVar(&o.exitSocks, "exit-socks", o.exitSocks, "optional loopback SOCKS5 exit (Tor, Psiphon or authorized Worker), TCP only")
	fs.BoolVar(&o.tun, "tun", o.tun, "route the whole system through ktest (Windows; asks for Administrator)")
	fs.StringVar(&o.bypassApps, "bypass-apps", o.bypassApps, "Windows TUN: comma-separated absolute executable paths")
	fs.StringVar(&o.bypassDomains, "bypass-domains", o.bypassDomains, "Windows TUN: comma-separated lowercase domains; *.example.org for subdomains")
	fs.BoolVar(&o.iranDirect, "iran-direct", o.iranDirect, "Windows TUN: Iran Hosted Domains and .ir (default on)")
	fs.StringVar(&o.bypassCIDRs, "bypass-cidrs", o.bypassCIDRs, "Windows TUN: comma-separated canonical CIDRs")
	fs.StringVar(&o.splitRouting, "split-routing", o.splitRouting, "Windows TUN tunnel/block targets and default outbound JSON")
	fs.BoolVar(&o.disableLANBypass, "no-bypass-lan", o.disableLANBypass, "disable the existing direct LAN exemption in Windows TUN")
	fs.BoolVar(&o.strictDNS, "strict-dns", o.strictDNS, "session-only Windows DNS leak protection (may affect core bootstrap)")
	fs.BoolVar(&o.cert, "cert", o.cert, "set up or renew the local certificate for domain fronting first (Windows asks you to confirm)")
	fs.BoolVar(&o.forceFront, "front", o.forceFront, "use domain fronting even when the system does not report the ktest CA as trusted (Firefox with its own store)")
	fs.DurationVar(&o.stagger, "stagger", o.stagger, "maximum preferred-path head start before the small fallback wave")
	fs.DurationVar(&o.firstByte, "first-byte", o.firstByte, "how long a path may take to answer the TLS ClientHello")
	fs.DurationVar(&o.ready, "ready", o.ready, "how long to wait for each core's local port")
	fs.BoolVar(&o.verbose, "v", o.verbose, "log every path decision and core output")
	return fs
}

func validateConnectOptions(o connectOptions) error {
	routing, err := systemtun.ParseRoutingRules(o.splitRouting)
	if err != nil {
		return err
	}
	if err := routing.Validate(splitBypass(o.bypassApps), splitBypass(o.bypassDomains), splitBypass(o.bypassCIDRs)); err != nil {
		return err
	}
	if (o.bypassApps != "" || o.bypassDomains != "" || o.bypassCIDRs != "" || o.splitRouting != "" || o.disableLANBypass || o.strictDNS) && (!o.tun || o.mode.isWindscribe() || runtime.GOOS != "windows") {
		return errors.New("split bypass requires KTest Windows TUN coverage")
	}
	if o.strictDNS && o.noDoH {
		return errors.New("strict DNS requires encrypted packet DNS; remove -no-doh")
	}
	if !smartproxy.ValidDestinationFamily(o.destinationFamily) {
		return errors.New("-ip-family must be both, ipv4 or ipv6")
	}
	if o.destinationFamily != "" && o.destinationFamily != "both" {
		if o.mode.isWindscribe() {
			return errors.New("Windscribe owns its VPN traffic family; select both in KTest and configure Windscribe separately")
		}
		if o.noDoH {
			return errors.New("single-family destination policy requires encrypted DNS; remove -no-doh")
		}
	}
	host, port, err := net.SplitHostPort(o.listen)
	if err != nil || port == "" || (host != "localhost" && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback())) {
		return errors.New("-listen must be a loopback host:port")
	}
	if _, err := parseConnectionMode(string(o.mode)); err != nil {
		return err
	}
	// The HTTP CONNECT listener is unauthenticated and must never listen on
	// a LAN/wildcard address. Windscribe additionally needs a fixed nonzero
	// SOCKS and HTTP port matching the user's app proxy setting.
	if !o.noHTTP {
		if err := validateProxyBind(o.httpListen, o.mode.isWindscribe()); err != nil {
			return fmt.Errorf("-http-listen: %w", err)
		}
	}
	if o.mode.isWindscribe() {
		if err := validateProxyBind(o.listen, true); err != nil {
			return fmt.Errorf("-listen: %w", err)
		}
	}
	if o.mode == ModeFast && (o.exitSocks != "" || strings.HasPrefix(o.aetherMethod, "psiphon") || o.aetherMethod == "tor") {
		return errors.New("Fast permits only native Aether exits; use Balanced for Psiphon, Tor or external SOCKS")
	}
	if o.mode == ModePsiphon && o.exitSocks != "" {
		return errors.New("Aether to Psiphon forbids -exit-socks: only managed Psiphon profiles may be used")
	}
	if o.mode.isWindscribe() && o.exitSocks != "" {
		return errors.New("Windscribe mode forbids -exit-socks: no foreign proxy/VPN exit may be used")
	}
	if err := o.ws.validate(); err != nil {
		return err
	}
	if o.ws.packetEnabled() {
		if !zapretOptionValid(o.ws.zapret) {
			return errors.New("-windscribe-zapret must be off, fake, split or combo")
		}
		if o.mode != ModeWindscribe || o.tun || !o.ws.direct || o.ws.serverIP != "" || o.ws.cdnHost != "" {
			return errors.New("Zapret2 requires local Windscribe WStunnel without ktest TUN, Aether, CDN or entry overrides")
		}
		if runtime.GOOS != "windows" {
			return errors.New("Windscribe Zapret2 is Windows-only")
		}
	}
	if o.mode != ModeWindscribe && o.ws.cdnHost != "" {
		return errors.New("-windscribe-cdn only applies to -mode windscribe")
	}
	if o.mode.isWindscribe() && o.tun {
		return errors.New("Windscribe bootstrap cannot run with ktest -tun; stop ktest's whole-PC tunnel first")
	}
	if o.strategies < 0 || o.strategies > 12 {
		return errors.New("-strategies must be 0..12")
	}
	if _, err := aetherTLSOptions(o); err != nil {
		return err
	}
	if !validAetherMethod(o.aetherMethod) {
		return errors.New("unknown -aether-method; use connect -h for supported methods")
	}
	if o.mode == ModeWindscribeAether && (o.noWarp || strings.HasPrefix(o.aetherMethod, "psiphon")) {
		return errors.New("Windscribe through Aether requires WARP; -no-warp and Psiphon methods are not allowed")
	}
	if o.mode.isWindscribe() && o.noHTTP {
		return errors.New("Windscribe OpenVPN TCP needs the local HTTP CONNECT bridge; remove -no-http")
	}
	if _, err := aether.NormalizeRegion(o.psiphonCountry); err != nil {
		return fmt.Errorf("-psiphon-country: %w", err)
	}
	if o.mode == ModePsiphon && o.aetherMethod != "" && o.aetherMethod != "auto" && !strings.HasPrefix(o.aetherMethod, "psiphon") {
		return errors.New("Psiphon mode requires a Psiphon method or auto")
	}
	return nil
}

// runConnect is `ktest connect`: connect now, with the defaults.
func runConnect(args []string) int {
	// An elevated handoff supplies every effective option. Do not read or
	// overwrite a different administrator's preferences in that child process.
	handoff := len(args) > 0 && args[0] == elevatedSessionArg
	settings, path, o := userSettings{}, "", defaultConnectOptions(defaultBase())
	var settingsErr error
	if handoff {
		args = args[1:]
	} else {
		settings, path, o, settingsErr = loadPreferences(o.base)
	}
	u := newTerm(os.Stdout)
	if settingsErr != nil {
		u.Line(toneWarn, "Saved settings unavailable; using defaults: %v", settingsErr)
	}
	fs := connectFlagSet(&o)
	save := fs.Bool("save", false, "keep this run's flags as the defaults for later runs; without it flags apply to this run only")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: ktest connect [-v]   (all other flags are for experiments; see -h)")
		return 2
	}
	mode, err := parseConnectionMode(string(o.mode))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	// Retain other policies' saved choices, but do not apply them to this one.
	// Explicit incompatible flags still reach validation and are rejected.
	explicit := map[string]string{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = f.Value.String() })
	o = optionsForMode(o, mode)
	for name, value := range explicit {
		_ = fs.Set(name, value) // already parsed successfully above
	}
	o.mode = mode
	if err := validateConnectOptions(o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if !handoff && *save && settings.rememberFlags(fs) {
		if err := saveSettings(path, settings); err != nil {
			u.Line(toneWarn, "Settings were not saved: %v", err)
		}
	}
	if o.cert && !ensureCert(u) {
		return 1
	}
	if o.tun && !systemtun.IsAdmin() {
		return relaunchElevated(u, o)
	}
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	return connectSession(ctx, o, nil, u)
}

var errAnotherSession = errors.New("another ktest connection is already running; disconnect it first (two sessions fight over the same ports, WARP keys and system proxy)")

// siteEvents prints the live feed: one line per site when its winning path is
// first known or changes, and at most one failure line per site every 20 s.
type siteEvents struct {
	t                *term
	last             map[string]string
	failedAt         map[string]time.Time
	ok, fail         atomic.Int64
	blocked          atomic.Int64 // refused by policy, not by the network
	tcpOnly          atomic.Int64
	latencyOK        atomic.Int64
	latencyFail      atomic.Int64
	windscribe       bool
	prepared         atomic.Int64
	earlyClosed      atomic.Int64
	rejected         atomic.Int64
	routes           map[string]*routeSelection
	setupTotal       time.Duration
	setupMax         time.Duration
	slow             int
	dropped          *atomic.Int64
	fronts           *hostAggregate
	verbose          bool
	windscribeReport func()
	// filtering describes the failure kinds and winning method families
	// learned on this network; lastFiltering is the last one printed.
	filtering     func() string
	lastFiltering string
}

type routeSelection struct {
	name  string
	count int
	setup time.Duration
}

func (s *siteEvents) print(e smartproxy.Event) {
	t := s.t
	if s.last == nil {
		s.last = make(map[string]string)
	}
	if s.failedAt == nil {
		s.failedAt = make(map[string]time.Time)
	}
	host := e.Host
	if host == "" {
		host = e.Site
	}
	key := net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), e.Port)
	target := host
	if e.Port != "" && e.Port != "443" {
		target = net.JoinHostPort(host, e.Port)
	}
	// Windscribe's serverlist ping_host uses HTTP on port 6464/latency.
	// This is a latency probe, not an OpenVPN handshake or data-plane failure.
	if s.windscribe && e.Port == "6464" && !e.EarlyClose {
		if e.TCPOnly {
			// A SOCKS CONNECT acknowledgement is not a completed HTTP ping.
			return
		}
		if e.OK {
			s.latencyOK.Add(1)
			if s.last[key] != "latency|ok" {
				s.last[key] = "latency|ok"
				t.Line(toneInfo, "%s · LATENCY RESPONSE · %s", t.Bold(target), t.Dim(shortDur(e.Took)))
			}
		} else {
			failed := s.latencyFail.Add(1)
			if s.verbose {
				// Diagnostic mode keeps the original endpoint and full error,
				// including repeated latency failures across different IPs.
				t.Line(toneWarn, "%s · LATENCY PROBE FAILED (not VPN handshake)", t.Bold(target))
				s.detail(e.Err)
			} else if failed == 1 || failed%25 == 0 || time.Since(s.failedAt["ws-latency-overview"]) >= 30*time.Second {
				s.failedAt["ws-latency-overview"] = time.Now()
				t.Line(toneWarn, "Windscribe LATENCY PROBE FAILED: %d %s (port 6464; not VPN handshake)", failed, plural(int(failed), "failure", "failures"))
				t.Note("Individual destinations and failures available with -v.")
			}
		}
		return
	}
	if s.verbose && s.filtering != nil && (e.Failure != "" || e.OK) {
		if summary := s.filtering(); summary != "" && summary != s.lastFiltering {
			s.lastFiltering = summary
			t.Note("Filtering here: %s", summary)
		}
	}
	if e.EarlyClose {
		s.earlyClosed.Add(1)
		if time.Since(s.failedAt[key+"|early"]) >= 20*time.Second {
			s.failedAt[key+"|early"] = time.Now()
			state := "EARLY CLOSE"
			if e.Stall {
				state = "STALLED AFTER HANDSHAKE"
			}
			t.Line(toneWarn, "%s · %s · %s", t.Bold(target), t.Yellow(state), e.Path)
			s.detail(e.Err)
		}
		return
	}
	if e.OK || e.TCPOnly {
		if s.routes == nil {
			s.routes = make(map[string]*routeSelection)
		}
		r := s.routes[e.Path]
		if r == nil {
			r = &routeSelection{name: e.Path}
			s.routes[e.Path] = r
		}
		r.count++
		r.setup += e.Took
		s.setupTotal += e.Took
		s.setupMax = max(s.setupMax, e.Took)
		if e.Took >= time.Second {
			s.slow++
		}
	}
	if e.TCPOnly {
		s.tcpOnly.Add(1)
		if isWindscribeCarrier(e.Path) {
			if s.windscribe {
				return
			} // target panels own carrier reporting
			path := e.Path
			if strings.HasPrefix(path, "raw OpenVPN") {
				path += " entry=" + e.Host
			}
			t.Line(toneInfo, "requested=%s · %s · %s · %s", t.Bold(e.Host), t.Cyan("OPENVPN REPLY"), path, t.Dim(shortDur(e.Took)))
			t.Note("Control framing only; VPN authentication and data not verified.")
			return
		}
		if s.last[key] == e.Path+"|TCP OPEN" {
			return
		}
		s.last[key] = e.Path + "|TCP OPEN"
		t.Line(toneInfo, "%s · %s · %s · %s", t.Bold(target), t.Cyan("TCP OPEN"), e.Path, t.Dim(shortDur(e.Took)))
		t.Note("TCP connected; no application response was checked before selection.")
		return
	}
	if e.Rejected {
		s.rejected.Add(1)
		if time.Since(s.failedAt[key]) >= 20*time.Second {
			s.failedAt[key] = time.Now()
			reason := e.Err
			if i := strings.LastIndex(reason, "): "); !s.verbose && i >= 0 {
				reason = reason[i+3:]
			}
			t.Line(toneWarn, "%s · %s", t.Bold(target), t.Yellow("CERTIFICATE REFUSED"))
			s.detail(reason)
			t.Note("Another route will be preferred on the next connection.")
		}
		return
	}
	if e.OK {
		slow := e.Took >= time.Second
		state := "ANSWERED"
		if e.Prepared {
			s.prepared.Add(1)
			state = "ROUTE READY"
		} else {
			s.ok.Add(1)
		}
		if e.TLSResponse {
			state = "TLS RESPONSE"
		}
		identity := fmt.Sprintf("%s|%s|%t", e.Path, state, slow)
		if s.last[key] == identity {
			return
		}
		s.last[key] = identity
		k := toneOK
		if slow {
			k = toneWarn
		}
		path := e.Path
		if e.Egress != "" {
			path += " · " + e.Egress
		}
		t.Line(k, "%s · %s · %s · %s", t.Bold(target), t.tinted(k, state), t.tinted(k, shortDur(e.Took)), path)
		return
	}
	if e.Blocked {
		// Deliberate and the same every time: say it once per host.
		s.blocked.Add(1)
		if s.last[key] != "blocked" {
			s.last[key] = "blocked"
			t.Line(toneWarn, "%s · %s · needs an exit outside Iran", t.Bold(target), t.Yellow("BLOCKED BY POLICY"))
		}
		return
	}
	s.fail.Add(1)
	if s.windscribe && strings.HasPrefix(e.Err, "Windscribe race failed") {
		return
	}
	if time.Since(s.failedAt[key]) < 20*time.Second {
		return
	}
	s.failedAt[key] = time.Now()
	reason := e.Err
	if i := strings.LastIndex(reason, ": "); !s.verbose && i >= 0 && len(reason) > 60 {
		reason = reason[i+2:]
	}
	if e.Failure != "" {
		t.Line(toneFail, "%s · %s · %s", t.Bold(target), t.Red("NO REPLY"), e.Failure)
	} else {
		t.Line(toneFail, "%s · %s", t.Bold(target), t.Red("NO REPLY"))
	}
	s.detail(reason)
}

func (s *siteEvents) detail(reason string) {
	if s.verbose {
		s.t.Note("%s", reason)
		return
	}
	s.t.Note("%s", trimDetail(reason))
	if len([]rune(reason)) > 70 {
		s.t.Note("Use -v for the full error.")
	}
}

// connectSession runs until ctx ends. preflight may carry a Google DNS check
// the caller already measured.
func connectSession(ctx context.Context, o connectOptions, preflight *dnscheck.Result, t *term) int {
	sessionStarted := time.Now() // the status panel counts the search from here
	t.Heading("connect", "Routing mode: "+string(o.mode))
	t.Note("Coverage: %s", connectionCoverage(o))
	t.Note("Managed destination IP family: %s", familyLabel(o.destinationFamily))
	t.Note("%s", o.mode.message())
	if o.mode.isWindscribe() || o.mode == ModeFast || o.destinationFamily != "" && o.destinationFamily != "both" {
		if err := validateConnectOptions(o); err != nil {
			t.Line(toneFail, "%v", err)
			return 2
		}
	}
	if o.mode == ModePsiphon && o.exitSocks != "" {
		t.Line(toneFail, "Aether to Psiphon forbids external SOCKS exits (-exit-socks)")
		return 2
	}
	if o.mode == ModeWindscribe {
		if o.exitSocks != "" {
			t.Line(toneFail, "Windscribe local-only mode forbids external SOCKS exits (-exit-socks)")
			return 2
		}
		// Mode policy is non-negotiable. Never load Aether, Psiphon, WARP,
		// Tor or foreign SOCKS, even when the user enabled them in Setup.
		o.noWarp = true
	}
	if o.mode.isWindscribe() && o.tun {
		t.Line(toneFail, "Windscribe bootstrap cannot share ktest's system-wide TUN; run without -tun")
		return 2
	}
	if o.mode.isWindscribe() && runtime.GOOS == "windows" {
		if names := activeKtestTUNs(); len(names) > 0 {
			t.Line(toneFail, "A ktest TUN is still active (%s). Stop whole-PC mode before connecting Windscribe.", strings.Join(names, ", "))
			return 2
		}
	}
	// First use should not require visiting Setup manually. Install only the
	// pinned native core here, before starting anti-DPI helper processes;
	// registration itself happens later through the local ByeDPI/Xray/fast
	// carrier or Psiphon CDN during the managed exit search. Never write
	// WARP credentials into the portable application directory.
	if !o.noWarp && (o.mode == ModeAether || o.mode == ModePsiphon ||
		o.mode == ModeTor || o.mode == ModeWindscribeAether) &&
		(!aetherHasModernCLI(ctx, aetherBinary(o.base)) || !fileOK(psiphonCore(o.base))) {
		t.Note("Managed core missing or outdated; attempting first-use installation from pinned Aether %s archive.", aetherVersion)
		url, digest, archiveErr := aetherArchiveFor(runtime.GOOS, runtime.GOARCH)
		if archiveErr == nil {
			installCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
			archiveErr = fetchAether(installCtx, url, digest, o.base)
			cancel()
		}
		if archiveErr != nil {
			t.Line(toneWarn, "Automatic Aether installation unavailable: %v", archiveErr)
			t.Note("Without Internet, extract the SHA-pinned Aether release into cores/ or supply a working local anti-DPI route. No identity files were removed.")
		} else {
			t.Line(toneOK, "Aether %s installed; missing identities will register via the available anti-DPI/Psiphon bootstrap routes.", aetherVersion)
		}
	}
	// Options are valid: from here this session owns ports, keys and the
	// system proxy, which a second session would fight over.
	release, err := claimSession()
	if err != nil {
		t.Line(toneFail, "%v", err)
		return 1
	}
	defer release()
	monitor := startWindscribeMonitor(ctx, o, t)
	if o.ws.packetEnabled() {
		if err := checkWindscribeZapret(o.base); err != nil {
			t.Line(toneFail, "%v", err)
			return 1
		}
		if monitor == nil {
			t.Line(toneFail, "Zapret2 needs the Windscribe CLI to observe the real VPN state")
			return 1
		}
		t.Note("Zapret2 %s: waiting for Windscribe's HTTP CONNECT target; filters may affect other processes using the same IP:443 during each outer handshake", o.ws.zapret)
	}
	// CLI status is advisory for the userspace HTTP/Aether carrier.
	// Never make a missing or blocked account API a prerequisite for the
	// transport that may make that API reachable. Still avoid actively
	// duplicating a known Connected/Connecting VPN session.
	if monitor != nil && windscribeShouldWaitForDisconnect(o.mode, monitor.State(), o.ws.packetEnabled()) {
		t.Note("Windscribe is %s. Waiting for its active connection to finish; no duplicate VPN attempt.", monitor.State())
		if !monitor.waitDisconnected(ctx) {
			return 0
		}
	}
	// Imported Xray profiles use this probe to configure their DNS path.
	// Native exit-only modes never start these profiles, and already verify
	// their real carrier. Do not gate their startup on unrelated public DNS.
	var dns dnscheck.Result
	if o.mode.allowsXray() {
		step := t.Progress("Checking the network", 2)
		ip, poisoned, derr := systemDNS(ctx, "www.youtube.com")
		step.Set(1, "system DNS")
		if preflight != nil {
			dns = *preflight
		} else {
			dns = dnscheck.CheckGoogleDNS(ctx)
		}
		step.Set(2, "")
		if ctx.Err() != nil {
			return 0
		}
		k := toneOK
		if poisoned || derr != nil || (!dns.UDP && !dns.TCP) {
			k = toneWarn
		}
		step.Finish(k, "")
		switch {
		case poisoned:
			if o.noDoH {
				t.Note("system DNS appears intercepted: www.youtube.com → %s (private/block-page address); -no-doh keeps it in use", ip)
			} else {
				t.Note("system DNS appears intercepted: www.youtube.com → %s (private/block-page address); ktest resolves sites over encrypted DNS instead", ip)
			}
		case derr != nil:
			t.Note("system DNS did not answer for www.youtube.com")
		default:
			t.Note("system DNS looks sane: www.youtube.com → %s", ip)
		}
		if !dns.UDP && !dns.TCP {
			t.Note("public resolver 8.8.8.8 is unreachable (UDP and TCP), so it is not relied on")
		}
	} else if preflight != nil {
		dns = *preflight
	}
	if ctx.Err() != nil {
		return 0
	}

	// The listen address is needed at the end; find out now, not after the cores
	// have been started.
	if chosen, changed, err := recoverSessionListen(o.mode, o.listen, connectListenDefault); err != nil {
		t.Println("")
		t.Box("CANNOT LISTEN", toneFail, []string{err.Error(), "An explicit -listen port is never changed without your request."})
		return 1
	} else if changed {
		t.Note("Default SOCKS port %s is occupied. Using %s for this session; the other process is untouched.", o.listen, chosen)
		o.listen = chosen
	}
	if !o.noHTTP {
		if chosen, changed, err := recoverSessionListen(o.mode, o.httpListen, connectHTTPDefault); err == nil {
			if changed {
				t.Note("Default HTTP port %s is occupied. Using %s; update any application's manual proxy setting.", o.httpListen, chosen)
				o.httpListen = chosen
			}
		} else if o.mode.isWindscribe() {
			t.Line(toneFail, "Windscribe requires its HTTP bridge: %v", err)
			return 1
		} else {
			t.Note("HTTP port preflight: %v (SOCKS can still work)", err)
		}
	}

	// 2. The cores that carry the external paths.
	// Psiphon and Tor dial out through Aether; their local carrier needs the
	// same anti-DPI cores even though the exit-only proxy never uses them.
	carried := (o.mode == ModePsiphon || o.mode == ModeTor) && o.exitSocks == "" && !o.noWarp
	var cores []*pathCore
	var skipped []string
	add := func(name string, port int, localDNS, localBypass bool, mk func(io.Writer) (launcher, error)) {
		c := &pathCore{name: name, port: port, logs: &tailBuffer{max: 4096}, localDNS: localDNS, localBypass: localBypass}
		if o.verbose {
			// Through the term so live progress and pinned boxes stay intact.
			c.logs.tee = &termLines{t: t}
		}
		l, err := mk(c.logs)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", name, err))
			return
		}
		c.launch = l
		cores = append(cores, c)
	}
	if !o.noXray && o.mode.allowsXray() {
		// Imported Xray profiles may contain foreign outbound proxies. Do
		// not trust a filename containing "fragment" as identity-preserving.
		for _, x := range []struct {
			variant string
			port    int
		}{{"B", connectXrayBPort}, {"A", connectXrayAPort}} {
			x := x
			if o.mode == ModeWindscribe {
				// Only our generated freedom/fragment configuration is trusted.
				// Imported subscription profiles remain prohibited in this mode.
				add("Xray local TCP fragment "+x.variant, x.port, true, true, func(w io.Writer) (launcher, error) { return localXrayLauncher(o.base, x.variant, x.port, w) })
			} else {
				add("Xray fragment "+x.variant, x.port, true, false, func(w io.Writer) (launcher, error) { return xrayLauncher(o.base, x.variant, x.port, w) })
			}
		}
	}
	if o.strategies > 0 && (!o.mode.exitOnly() || o.mode == ModeAether || carried) {
		bin := byeDPIBinary(o.base)
		list, _, err := loadStrategies(o.base)
		switch {
		case !fileOK(bin):
			skipped = append(skipped, "ByeDPI: missing "+bin)
		case err != nil:
			skipped = append(skipped, "ByeDPI strategies: "+err.Error())
		default:
			if len(list) > o.strategies {
				list = list[:o.strategies]
			}
			for i, s := range list {
				s, port := s, connectByeDPIBase+i
				add("ByeDPI "+s.Label, port, true, true, func(w io.Writer) (launcher, error) { return byeDPILauncher(bin, port, s.Args, w), nil })
			}
		}
	}

	var live []*pathCore
	for _, c := range cores {
		if err := portFree(c.port); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", c.name, err))
			continue
		}
		cctx, cancel := context.WithCancel(ctx)
		rc := &runningCore{cancel: cancel, done: make(chan struct{})}
		c.run = rc
		go func(c *pathCore) {
			rc.err = c.launch(cctx, &dns)
			close(rc.done)
		}(c)
		live = append(live, c)
	}
	defer func() {
		for _, c := range live { // ask all to end first, then wait: stops in parallel
			c.run.cancel()
		}
		for _, c := range live {
			c.run.stop()
		}
	}()

	var up []*pathCore
	var failed []string
	if len(live) > 0 {
		progressLabel := "Starting external paths"
		if o.mode == ModeWindscribe {
			progressLabel = "Starting LOCAL anti-DPI paths"
		}
		prog := t.Progress(progressLabel, len(live))
		var mu sync.Mutex
		var wg sync.WaitGroup
		finished := 0
		for _, c := range live {
			wg.Add(1)
			go func(c *pathCore) {
				defer wg.Done()
				wait := waitForPort
				if strings.HasPrefix(c.name, "ByeDPI ") {
					wait = waitForByeDPI
				}
				ok := wait(ctx, c.run.done, c.port, o.ready)
				mu.Lock()
				defer mu.Unlock()
				finished++
				if ok {
					up = append(up, c)
				} else {
					note := "port did not open"
					select {
					case <-c.run.done:
						if c.run.err != nil {
							note = c.run.err.Error()
						}
					default:
						if l := c.logs.lastLine(); l != "" {
							note += "; " + l
						}
					}
					failed = append(failed, c.name+": "+note)
				}
				prog.Set(finished, fmt.Sprintf("%d ready", len(up)))
			}(c)
		}
		wg.Wait()
		if ctx.Err() != nil {
			return 0
		}
		kind := toneOK
		if len(up) < len(live) {
			kind = toneWarn
		}
		if len(up) == 0 {
			kind = toneFail
		}
		prog.Finish(kind, fmt.Sprintf("%d of %d ready", len(up), len(live)))
	}
	for _, s := range append(skipped, failed...) {
		t.Note("skipped %s", s)
	}
	sort.Slice(up, func(i, j int) bool { return up[i].port < up[j].port })

	// 3. Assemble the race. Initial order is the initial head start: the uncut
	// baseline first, so unblocked sites never pay for a cut ClientHello.
	var ups, carrierUps []smartproxy.Upstream
	if !o.noDirect && (!o.mode.exitOnly() || o.mode == ModeAether) && o.mode != ModeWindscribe {
		ups = append(ups, smartproxy.PlainUpstreams()...)
	}
	if carried {
		// Only the carrier gets these; the exit-only proxy stays fail-closed.
		if !o.noDirect {
			carrierUps = append(carrierUps, smartproxy.PlainUpstreams()...)
		}
		for _, c := range up {
			carrierUps = append(carrierUps, smartproxy.Upstream{Name: c.name, Addr: fmt.Sprintf("127.0.0.1:%d", c.port), LocalDNS: c.localDNS, Rank: 2, LocalBypass: c.localBypass})
		}
		if !o.noSelf {
			carrierUps = append(carrierUps, smartproxy.DesyncUpstreams()...)
		}
		carrierUps = append(carrierUps, localZapretUpstreams(o.base)...)
		up = nil
	}
	for _, c := range up {
		rank := 2
		if !c.localBypass {
			rank = 3
		}
		ups = append(ups, smartproxy.Upstream{
			Name: c.name, Addr: fmt.Sprintf("127.0.0.1:%d", c.port),
			LocalDNS: c.localDNS, SoftResolve: strings.HasPrefix(c.name, "Xray") && !c.localBypass,
			Rank: rank, LocalBypass: c.localBypass,
		})
	}
	if !o.noSelf && (!o.mode.exitOnly() || o.mode == ModeAether) {
		ups = append(ups, smartproxy.DesyncUpstreams()...)
	}
	if o.mode == ModeBalanced || o.mode == ModeFast {
		ups = append(ups, localZapretUpstreams(o.base)...)
	}
	// An independent, already-running TCP exit (e.g. Tor, Psiphon or a
	// user-owned serverless Worker) can carry Windscribe's TCP bootstrap
	// when all direct anti-DPI routes fail. Never loop back into ktest.
	if o.exitSocks != "" {
		exit, e := net.ResolveTCPAddr("tcp", o.exitSocks)
		socks, _ := net.ResolveTCPAddr("tcp", o.listen)
		http, _ := net.ResolveTCPAddr("tcp", o.httpListen)
		if e != nil || exit.IP == nil || !exit.IP.IsLoopback() || exit.Port == 0 ||
			(socks != nil && exit.Port == socks.Port) || (http != nil && exit.Port == http.Port) {
			t.Line(toneFail, "-exit-socks must be a distinct loopback SOCKS5 port (not ktest's own listeners)")
			return 2
		}
		ip, country, checked := probeForeignExit(ctx, o.exitSocks)
		if o.mode == ModeTor && checked == nil {
			checked = probeTorExit(ctx, o.exitSocks)
		}
		if checked == nil {
			t.Note("External SOCKS exit verified outside Iran: %s (%s)", ip, country)
		} else {
			t.Note("External SOCKS exit not verified outside Iran: %v", checked)
		}
		ups = append(ups, smartproxy.Upstream{
			Name: "External SOCKS exit", Addr: o.exitSocks, Exit: true, AIEligible: checked == nil, Late: !o.mode.exitOnly(), Rank: 3,
		})
	}
	if len(ups) == 0 && !o.mode.exitOnly() && !o.forceFront {
		t.Box("NOTHING TO RUN", toneFail, []string{"No path is available. Extract the complete portable ZIP (cores/ and profiles/)", "or run `ktest doctor`."})
		return 1
	}
	events := make(chan smartproxy.Event, 256)
	progressEvents := make(chan wsProgressEvent, 64)
	var dropped atomic.Int64
	var liveProxy atomic.Pointer[smartproxy.Proxy]
	exitDemand := make(chan struct{}, 1)
	cfg := smartproxy.Config{
		Upstreams: ups, Stagger: o.stagger, FirstByteTimeout: o.firstByte, DestinationFamily: o.destinationFamily,
		VerifyExit: func(ctx context.Context, u smartproxy.Upstream) error {
			_, _, err := egresscheck.ProbeForeignExitFamily(ctx, u.Addr, o.destinationFamily)
			return err
		},
		VerifyCarrier: func(ctx context.Context, u smartproxy.Upstream) error {
			_, _, err := egresscheck.ProbeExitLocationFamily(ctx, u.Addr, o.destinationFamily)
			return err
		},
		OnEvent: func(e smartproxy.Event) {
			if e.Probe {
				return
			}
			select {
			case events <- e:
			default:
				dropped.Add(1)
			}
		},
	}
	if o.mode == ModeBalanced || o.mode == ModeFast {
		if network := networkSignature(ctx); network != "" {
			cfg.HistoryFile, cfg.HistoryKey = routeHistory(network, o.mode)
		}
		cfg.EnsureExit = func(wait context.Context) error {
			if err := wait.Err(); err != nil {
				return err
			}
			select {
			case exitDemand <- struct{}{}:
			default:
			}
			if p := liveProxy.Load(); p != nil && waitForVerifiedExit(wait, p) {
				return nil
			}
			if err := wait.Err(); err != nil {
				return err
			}
			return errors.New("no permitted exit available")
		}
		if o.noWarp || !fileOK(aetherBinary(o.base)) {
			cfg.EnsureExit = nil
		}
	}
	o.mode.configure(&cfg)
	if o.mode == ModeWindscribe {
		cfg.RejectExits = true // guard both initial and dynamically added routes
		cfg.LocalOnly = true   // also reject plain/unknown relays and takeovers
	}
	logDNS := func(f string, a ...any) {
		if o.verbose {
			t.Printf("    %s\n", t.Dim("dns: "+fmt.Sprintf(f, a...)))
		}
	}
	var dohA, dohAAAA smartproxy.Resolver
	singleFamily := o.destinationFamily != "" && o.destinationFamily != "both"
	dnsGeneration := func() uint64 {
		if p := liveProxy.Load(); p != nil {
			_, generation := p.ExitCarriers()
			return generation
		}
		return 0
	}
	if !o.noDoH {
		var carriers []string
		for _, u := range ups {
			if u.Addr != "" {
				carriers = append(carriers, u.Addr)
			}
		}
		dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
			if p := liveProxy.Load(); p != nil {
				if exits, _ := p.ExitCarriers(); len(exits) > 0 {
					// A bare TCP acknowledgement on a filtered direct route
					// must not beat the newly working tunnel and fail at TLS.
					return raceDialPaths(ctx, exits, addr, false)
				}
			}
			return raceDial(ctx, carriers, addr)
		}
		// The public resolvers are filtered by address on many networks; the ECH
		// route to Cloudflare's resolver is not, and needs neither DNS nor a path.
		endpoints := append(append([]smartproxy.DoHEndpoint(nil), smartproxy.DefaultDoH...), echDoHEndpoint())
		wireDial := dial
		if o.mode.exitOnly() {
			wireDial = func(ctx context.Context, _, address string) (net.Conn, error) {
				p := liveProxy.Load()
				if p == nil {
					return nil, errors.New("packet DNS is waiting for the Go connection core")
				}
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				if o.mode == ModeAether {
					return p.DialExitCarrierDNS(ctx, host, port)
				}
				return p.DialVerifiedExitDNS(ctx, host, port)
			}
		}
		if singleFamily {
			// Domain resolution introduced by a forced-family policy must
			// not send names to the physical/system DNS resolver.
			// JSON DNS requires the ordinary JSON endpoints (not wire DoH).
			endpoints = nil
			for _, ep := range smartproxy.DefaultDoH {
				if ep.Addr != "" && ep.FrontSNI == "" {
					endpoints = append(endpoints, ep)
				}
			}
			if o.mode.exitOnly() {
				dial = wireDial
			}
		}
		dohA = smartproxy.NewDoH(endpoints, dial, nil)
		dohAAAA = smartproxy.NewDoHType(endpoints, dial, nil, "AAAA")
		exchange, closePacketDNS := smartproxy.NewWireDoH(connectiondns.PacketEndpoints(!o.mode.exitOnly() && !singleFamily), wireDial, nil)
		cfg.ExchangeDNS = exchange
		defer closePacketDNS()
	}
	resolverOptions := smartproxy.TrustedOptions{DoH: dohA, DoHGeneration: dnsGeneration, Logf: logDNS}
	if singleFamily {
		resolverOptions.System = func(context.Context, string, string) ([]net.IP, error) {
			return nil, errors.New("single-family destinations require encrypted DNS")
		}
	}
	cfg.Resolve = smartproxy.NewTrusted(resolverOptions)
	resolverOptions.DoH, resolverOptions.IPv6 = dohAAAA, true
	cfg.Resolve6 = smartproxy.NewTrusted(resolverOptions)

	// Domain fronting is a takeover path: it needs the application to trust the
	// ktest CA, so it is only added when the system says it does.
	var fronter *front.Fronter
	frontHistory := &hostAggregate{rows: map[string]*hostRow{}}
	frontNote := ""
	if !singleFamily && frontingAllowed(o.mode) {
		// A CDN front can act as an egress/HTTP takeover; its public-IP
		// semantics are not guaranteed. Local-only means no CDN relay.
		fronter, frontNote = newFronter(o, cfg.Resolve, t, logDNS, frontHistory)
	}
	if fronter != nil {
		cfg.Upstreams = append(cfg.Upstreams, fronter.Upstream())
	}
	if o.verbose {
		cfg.Logf = func(f string, a ...any) { t.Printf("    %s\n", t.Dim(fmt.Sprintf(f, a...))) }
	}
	proxy, err := smartproxy.New(cfg)
	if err != nil {
		t.Line(toneFail, "%v", err)
		return 2
	}
	liveProxy.Store(proxy)
	if carried {
		if o.carrierSource, err = newCarrierSource(carrierUps, cfg); err != nil {
			t.Note("local anti-DPI carrier unavailable (%v); %s dials directly", err, o.mode)
		}
	}
	connection, err := connectionsession.Start(ctx, proxy, o.listen)
	if err != nil {
		t.Line(toneFail, "cannot listen on %s: %v", o.listen, err)
		return 1
	}
	defer connection.Stop()
	l := connection.SOCKS
	monitor.attach(proxy)
	_, portText, _ := net.SplitHostPort(l.Addr().String())
	var lport int
	fmt.Sscanf(portText, "%d", &lport)
	// Windscribe accepts an HTTP upstream proxy, while Connect speaks SOCKS5.
	// The HTTP bridge shares Connect's learned path selection without changing
	// system DNS, routing, or trust stores.
	httpAddr := ""
	var windscribeBridge *wsBridge
	if !o.noHTTP {
		var httpDial func(context.Context, string, string) (net.Conn, error)
		if o.mode.isWindscribe() {
			dial := proxy.DialWindscribeLocal
			if o.mode == ModeWindscribeAether {
				dial = proxy.DialExitCarrier
			}
			if o.mode == ModeWindscribe {
				logf := cfg.Logf
				if logf == nil {
					logf = func(string, ...any) {}
				}
				// API TLS must use the existing first-response race: a local
				// SOCKS acknowledgement alone can select a silent Xray path.
				apiDial := func(ctx context.Context, host, port string) (net.Conn, error) {
					return smartproxy.DialVia(ctx, l.Addr().String(), host, port, 8*time.Second)
				}
				bridge := newWSBridge(o.ws, apiDial, cfg.OnEvent, logf)
				if o.ws.packetEnabled() {
					bridge.packet = newWSPacketDesync(o.base, o.ws.zapret, t.Note)
				}
				windscribeBridge = bridge
				bridge.historyPath = filepath.Join(o.base, "cache", "windscribe-method-history.jsonl")
				bridge.methods = proxy.WindscribeMethods
				bridge.view = &wsProgressView{t: t, verbose: o.verbose}
				bridge.onProgress = func(key string, force bool) {
					select {
					case progressEvents <- wsProgressEvent{key: key, force: force}:
					default: // the tracker retains all outcomes; a later snapshot includes them
					}
				}
				bridge.carrierLocal = proxy.DialWindscribeCarrier
				monitor.onConnected(bridge.observeCLIConnected)
				bridge.catalog = newWSNodeCatalog()
				cachePath := filepath.Join(o.base, "cache", "windscribe-nodes.json")
				bridge.catalog.load(cachePath)
				// Mark startup discovery pending before the worker is scheduled:
				// a first CONNECT must not observe zero in-flight sources.
				bridge.catalog.beginFetch()
				catalogTransport := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					host, port, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}
					return apiDial(ctx, host, port)
				}}
				defer catalogTransport.CloseIdleConnections()
				catalogClient := &http.Client{Transport: catalogTransport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
					return errors.New("Windscribe node-list redirects are not accepted")
				}}
				// Mark both sources in-flight before the HTTP proxy can receive
				// its first CONNECT; scheduling the goroutine is not enough.
				bridge.catalog.beginFetch()
				go bridge.catalog.run(ctx, catalogClient, cachePath, logf)
				bridge.note = func(f string, a ...any) { t.Line(toneInfo, f, a...) }
				if o.ws.cdnHost != "" && o.ws.cdnEdges == "" {
					if ips, err := edges.CloudflareCandidates(300); err == nil {
						// Cloudflare edges verified by `ktest scan` here go first.
						ips = withSavedCloudflareEdges(networkSignature(ctx), ips)
						t.Line(toneInfo, "Scanning %d Cloudflare IPs for edges that reach %s", len(ips), o.ws.cdnHost)
						go bridge.scanCDNEdges(ctx, ips)
					}
				}
				dial = bridge.Dial
			}
			httpDial = dial
		}
		httpAddr, err = connection.StartHTTP(o.httpListen, httpDial)
		if err != nil {
			if o.mode.isWindscribe() {
				t.Line(toneFail, "Windscribe HTTP bridge could not listen on %s: %v; VPN transport not prepared", o.httpListen, err)
				return 1
			}
			t.Note("HTTP proxy unavailable: %v (SOCKS5 still works)", err)
		} else {
			// Never request Windscribe auto-reconnect until its configured
			// local HTTP CONNECT proxy has actually bound the port.
			if o.mode.isWindscribe() {
				monitor.markBridgeReady()
			}
		}
	}
	var warpNote string
	var currentExitStatus func() string
	var stopWarp func()
	if o.mode == ModeTor {
		warpNote, stopWarp = startTor(ctx, o, proxy, t)
	} else if o.mode == ModeWindscribe {
		warpNote = "disabled: local anti-DPI only; Psiphon/Aether/WARP/Tor and foreign exits prohibited"
		stopWarp = func() {}
	} else if o.mode == ModeBalanced || o.mode == ModeFast {
		currentExitStatus, stopWarp = startWarpOnDemand(ctx, o, proxy, t, exitDemand)
	} else {
		currentExitStatus, stopWarp = startWarp(ctx, o, proxy, t, monitor)
	}
	defer stopWarp()

	// Website probes belong to explicit diagnostics. Listener startup must not
	// depend on a few landing pages or claim that feeds, APIs and media work.
	verdict := toneInfo
	if o.mode.exitOnly() && !exitReady(o.mode, proxy) {
		waiting := "Waiting for a working exit"
		if o.mode == ModeWindscribeAether {
			waiting = "Finding WARP carrier; wait before connecting Windscribe"
		}
		wstep := t.Progress(waiting, 1)
		wctx, wcancel := context.WithTimeout(ctx, 20*time.Second)
		available := waitForExit(wctx, func() bool { return exitReady(o.mode, proxy) })
		wcancel()
		if ctx.Err() != nil {
			return 0
		}
		if available {
			wstep.Finish(toneOK, exitReadyNote(o.mode, proxy))
		} else {
			verdict = toneFail
			wstep.Finish(toneWarn, "still searching; managed traffic remains blocked until an exit verifies")
		}
	}

	// Verify requested coverage before announcing READY.
	coverage := "Proxy · configure SOCKS5/HTTP in each application"
	if o.mode.isWindscribe() {
		coverage = "Windscribe bridge · Windscribe controls system coverage"
	}
	var tn *tunnel
	tunPending := false
	tunAttempts := 0
	var tunRetryAt time.Time
	if o.tun {
		coverage = "TUN inactive · local proxy listener only"
		if verdict != toneFail {
			tunAttempts++
			tn = startTunnelWithBypass(ctx, o.base, lport, o.verbose, o.mode.tunUDP(), t, o.destinationFamily, o.bypassApps, splitpreset.IranDomains(o.bypassDomains, o.iranDirect), o.bypassCIDRs, o.disableLANBypass, o.strictDNS, o.noDoH, o.splitRouting)
			defer tn.stop(t)
			if ctx.Err() != nil {
				return 0
			}
			if tn != nil {
				coverage = "TUN active · system HTTPS route verified; bypass rules apply · " + tn.summary
				verdict = toneOK
			} else {
				if singleFamily {
					t.Line(toneFail, "Requested single-family TUN failed; connection stopped rather than silently continuing proxy-only.")
					return 1
				}
				verdict = toneWarn
				tunPending = true
				tunRetryAt = time.Now().Add(tunRetryDelay(tunAttempts))
				t.Note("Whole-PC tunnel failed its first check; will retry inside this session without restarting ktest.")
			}
		} else {
			// Whole-PC routing waits for the exit instead of being dropped.
			tunPending = true
			t.Note("Whole-PC TUN will start automatically once connected.")
		}
	}

	// A verified TUN can refresh the next-session Iran database without
	// delaying startup or changing the current route snapshot.
	iranRefreshCtx, stopIranRefresh := context.WithCancel(ctx)
	defer stopIranRefresh()
	iranRefreshStarted := false
	startIranRefresh := func() {
		if !iranRefreshStarted && o.iranDirect && tn != nil {
			iranRefreshStarted = true
			go splitpreset.AutoRefresh(iranRefreshCtx, o.base, l.Addr().String())
		}
	}
	startIranRefresh()

	// 5. The result.
	title := map[tone]string{toneInfo: "PROXY LISTENING", toneOK: "TUN TCP VERIFIED", toneWarn: "COVERAGE NOT VERIFIED", toneFail: "WAITING FOR VERIFIED EXIT"}[verdict]
	// Except for local-only Windscribe, the live panel answers "connected?";
	// this box only lists how to reach the proxy, so it never goes stale.
	liveStatus := o.mode != ModeWindscribe
	if liveStatus {
		title, verdict = "CONNECTION DETAILS", toneInfo
	}
	if o.mode == ModeWindscribeAether {
		title = "WINDSCRIBE BRIDGE DETAILS"
	}
	if o.mode == ModeWindscribe {
		// Drawn once, before Windscribe connects: it must not claim either
		// way. The live lines below report Windscribe's state as it changes.
		title, verdict = "WINDSCRIBE BRIDGE READY · CONNECT IN WINDSCRIBE", toneInfo
		if !proxy.HasLocalBypass() && !o.ws.enabled() {
			title = "NO LOCAL ANTI-DPI PATH AVAILABLE"
		}
	}
	pathsDesc := fmt.Sprintf("%d configured routes · adaptive selection per hostname and port", len(proxy.Stats()))
	if o.mode.exitOnly() {
		pathsDesc = "Verified foreign exits only; direct fallback blocked"
		if o.mode == ModeAether {
			pathsDesc = "WARP exit only; direct fallback blocked"
		}
	}
	if o.mode.isWindscribe() {
		pathsDesc = fmt.Sprintf("%d local anti-DPI paths; no plain or foreign exits", len(ups))
		if o.mode == ModeWindscribeAether {
			pathsDesc = "Aether WARP only; no plain/local/Psiphon/Tor fallback"
		}
		if o.mode == ModeWindscribe && o.ws.enabled() {
			pathsDesc = o.ws.describe() + " + " + pathsDesc
		}
	}
	var lines []string
	field := func(label, value string) {
		for i, line := range wrapText(value, max(t.width()-15, 1)) {
			prefix := strings.Repeat(" ", 10)
			if i == 0 {
				prefix = t.Bold(fmt.Sprintf("%-8s", label)) + "  "
			}
			lines = append(lines, prefix+line)
		}
	}
	if !liveStatus {
		field("Coverage", coverage)
	}
	field("SOCKS", "socks5://"+l.Addr().String()+t.Dim(" · remote DNS in the app"))
	field("Paths", pathsDesc)
	if httpAddr != "" {
		field("HTTP", "http://"+httpAddr+t.Dim(" · CONNECT, TCP only"))
		if o.mode.isWindscribe() {
			field("VPN", t.Yellow("Windscribe on OpenVPN TCP 443; only Windscribe can confirm the VPN connected"))
			if o.mode == ModeWindscribeAether {
				field("Carrier", "Aether WARP -> Windscribe; keep this process running; exclude ktest/aether from Windscribe VPN routes")
			}
		}
	}
	if frontNote != "" {
		field("Front", t.Dim(frontNote))
	}
	if currentExitStatus != nil {
		warpNote = currentExitStatus()
	}
	if !liveStatus {
		field("Exit", t.Dim(warpNote))
	}
	field("Policy", string(o.mode))
	switch {
	case o.mode == ModeWindscribeAether:
		field("Result", "Live status below says when to connect Windscribe or keep waiting")
	case o.mode.isWindscribe():
		if monitor == nil || monitor.State() == windscribeUnknown {
			field("Result", t.Yellow("Windscribe CLI unverified; bridge listening only; VPN and auto-reconnect NOT confirmed"))
		} else {
			field("Result", t.Dim("Windscribe CLI monitored; carrier readiness is not VPN authentication"))
		}
	}
	if !liveStatus {
		field("Stop", o.stopHint)
	}
	t.Println("")
	t.Box(title, verdict, lines)
	t.Println("")
	if o.mode == ModeWindscribe {
		t.Println("  " + t.Dim("Windscribe targets (grouped by exact IP and location; unused methods are tried first)"))
		t.Note("requested = Windscribe's target; entry = carrier address; VPN IP = Windscribe-reported exit, shown separately by CLI")
	} else {
		t.Println("  " + t.Dim("Live connections (a site is listed when its winning path is known or changes)"))
		t.Note("System route follows the current OS network, including any existing VPN. Exit IP samples are reported separately; per-site public IP is not inferred.")
	}

	// 6. Live feed until the user disconnects.
	for len(events) > 0 { // self-test traffic is already reported above
		<-events
	}
	dropped.Store(0)
	refreshRangesInBackground(ctx, o.listen, func(f string, a ...any) {
		if o.verbose {
			t.Note(f, a...)
		}
	})
	feed := &siteEvents{t: t, last: map[string]string{}, failedAt: map[string]time.Time{}, verbose: o.verbose, dropped: &dropped, fronts: frontHistory, windscribe: o.mode.isWindscribe(),
		filtering: proxy.FilteringSummary}
	if windscribeBridge != nil {
		feed.windscribeReport = windscribeBridge.reportProgress
	}
	var status *connectionStatus
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	if liveStatus {
		now := time.Now()
		status = &connectionStatus{t: t, mode: o.mode, proxy: proxy, exit: currentExitStatus, socks: l.Addr().String(), http: httpAddr,
			stop: o.stopHint, tunWant: o.tun, tunOn: func() bool { return tn.active() },
			tunPending: func() bool { return tunPending }, tunDetails: func() string {
				if tn.active() {
					return tn.summary
				}
				return ""
			}, feed: feed, started: sessionStarted, since: sessionStarted, windscribe: monitor}
		if warpNote != "" && currentExitStatus == nil {
			status.exit = func() string { return warpNote }
		}
		status.render(now)
		defer status.close()
	}
	for {
		select {
		case <-tick.C:
			if status == nil {
				continue
			}
			if tn != nil {
				select {
				case <-tn.done:
					tn.stop(t)
					tn = nil
					if singleFamily {
						t.Line(toneFail, "Single-family system tunnel stopped; reconnect explicitly. OS traffic is no longer managed.")
						return 1
					}
					tunPending = true
					tunRetryAt = time.Now().Add(tunRetryDelay(tunAttempts))
					t.Line(toneWarn, "System tunnel exited; traffic is proxy-only until a new tunnel is verified.")
				default:
				}
			}
			if tunPending && (!o.mode.exitOnly() || exitReady(o.mode, proxy)) &&
				!time.Now().Before(tunRetryAt) && tunAttempts < 3 {
				tunAttempts++
				t.ClearPinnedBox()
				candidate := startTunnelWithBypass(ctx, o.base, lport, o.verbose, o.mode.tunUDP(), t, o.destinationFamily, o.bypassApps, splitpreset.IranDomains(o.bypassDomains, o.iranDirect), o.bypassCIDRs, o.disableLANBypass, o.strictDNS, o.noDoH, o.splitRouting)
				if candidate != nil {
					tn = candidate
					startIranRefresh()
					tunPending = false
					defer candidate.stop(t)
				} else {
					tunRetryAt = time.Now().Add(tunRetryDelay(tunAttempts))
					if tunAttempts >= 3 {
						tunPending = false
						t.Line(toneWarn, "TUN could not verify after three attempts; proxy remains available. See Diagnose before trying Whole PC again.")
					}
				}
				if ctx.Err() != nil {
					return 0
				}
			}
			if tunPending && tunAttempts >= 3 {
				tunPending = false
				t.Line(toneWarn, "TUN stopped repeatedly; keeping proxy-only coverage until reconnect.")
			}
			status.render(time.Now())
		case <-connection.Done():
			if status != nil {
				status.close()
			}
			for len(events) > 0 {
				feed.print(<-events)
			}
			summarize(t, feed, fronter)
			if err := connection.Err(); err != nil {
				t.Line(toneFail, "Connection stopped: %v", err)
				return 1
			}
			return 0
		case e := <-events:
			feed.print(e)
		case progress := <-progressEvents:
			if windscribeBridge != nil {
				windscribeBridge.view.show(windscribeBridge.progressSnapshot(progress.key), progress.force)
			}
		}
	}
}

// routeHistory is where Balanced/Fast keep route learning and the network's
// filtering priors; the key isolates networks and modes.
func routeHistory(network string, mode ConnectionMode) (file, key string) {
	return filepath.Join(warpDir(), "routes-"+network+"-"+string(mode)+".json"), network + "/" + string(mode)
}

func trimDetail(s string) string {
	runes := []rune(s)
	if len(runes) > 70 {
		return string(runes[:70]) + "…"
	}
	return s
}

// summarize prints what happened during the session.
func summarize(t *term, feed *siteEvents, fronter *front.Fronter) {
	if feed.windscribeReport != nil {
		feed.windscribeReport()
	}
	t.Println("")
	t.Println("  " + t.Bold("Session summary"))
	ok, fail := feed.ok.Load(), feed.fail.Load()
	if n := feed.tcpOnly.Load(); n > 0 {
		t.Note("%d TCP proxy requests accepted; application/VPN negotiation unverified", n)
	}
	if ok, failed := feed.latencyOK.Load(), feed.latencyFail.Load(); ok+failed > 0 {
		t.Note("Windscribe latency probes (not VPN checks): %d answered, %d failed", ok, failed)
	}
	if n := feed.prepared.Load(); n > 0 {
		t.Note("%d fronting routes prepared; application acceptance checked separately", n)
	}
	if n := feed.rejected.Load(); n > 0 {
		t.Line(toneWarn, "%d application %s; another route preferred on retry", n, plural(int(n), "refusal", "refusals"))
	}
	if n := feed.blocked.Load(); n > 0 {
		t.Note("%d %s held back until a permitted exit was ready; not network failures", n, plural(int(n), "connection", "connections"))
	}
	if n := feed.earlyClosed.Load(); n > 0 {
		t.Note("%d connections closed or stalled before post-hello response data", n)
	}
	if feed.filtering != nil {
		if summary := feed.filtering(); summary != "" {
			t.Note("Filtering learned on this network: %s", summary)
		}
	}
	if ok+fail > 0 {
		t.Note("Initial responses: %d · no working route: %d", ok, fail)
	} else if feed.tcpOnly.Load() == 0 && feed.prepared.Load() == 0 {
		t.Note("No connections were made through the proxy")
	}
	var routes []*routeSelection
	selected := 0
	for _, r := range feed.routes {
		routes = append(routes, r)
		selected += r.count
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].count == routes[j].count {
			return routes[i].name < routes[j].name
		}
		return routes[i].count > routes[j].count
	})
	if selected > 0 {
		t.Note("Route setup: %s average · %s longest · %d slow (1s+) connections", shortDur(feed.setupTotal/time.Duration(selected)), shortDur(feed.setupMax), feed.slow)
	}
	for i, r := range routes {
		if i == 8 {
			break
		}
		t.Note("%s · %d selected · %s average setup", r.name, r.count, shortDur(r.setup/time.Duration(r.count)))
	}
	if feed.dropped != nil && feed.dropped.Load() > 0 {
		t.Line(toneWarn, "%d live events omitted under load; displayed counts are partial", feed.dropped.Load())
	}
	if fronter != nil {
		if feed.fronts != nil {
			for _, l := range feed.fronts.problems() {
				t.Note("%s", l)
			}
		}
		acc, ref := fronter.Stats()
		if acc+ref > 0 || fronter.Disabled() != "" {
			t.Note("fronting TLS (including startup checks): %d accepted, %d refused by applications", acc, ref)
		}
		if learned := fronter.Learned(); len(learned) > 0 {
			t.Note("fronts that worked here: %s", strings.Join(learned, "; "))
		}
	}
	t.Println("")
}

// raceDial connects to host:port (an IP literal, so no DNS) through every
// SOCKS carrier and directly at the same time, and keeps the first connection.
func raceDial(ctx context.Context, carriers []string, addr string) (net.Conn, error) {
	return raceDialPaths(ctx, carriers, addr, true)
}

func raceDialPaths(ctx context.Context, carriers []string, addr string, direct bool) (net.Conn, error) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		c   net.Conn
		err error
	}
	n := len(carriers)
	if direct {
		n++
	}
	if n == 0 {
		return nil, errors.New("no DNS carrier available")
	}
	ch := make(chan res, n)
	for _, carrier := range carriers {
		go func(carrier string) {
			c, err := smartproxy.DialVia(rctx, carrier, h, p, 5*time.Second)
			ch <- res{c, err}
		}(carrier)
	}
	if direct {
		go func() {
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(rctx, "tcp", addr)
			ch <- res{c, err}
		}()
	}
	var winner net.Conn
	var last error
	for i := 0; i < n; i++ {
		r := <-ch
		if r.err != nil {
			last = r.err
			continue
		}
		if winner == nil {
			winner = r.c
			cancel()
			continue
		}
		_ = r.c.Close()
	}
	if winner == nil {
		return nil, last
	}
	return winner, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// newFronter builds the domain-fronting path when it is wanted and usable, and
// returns a one-line explanation of its state for the result box.
func newFronter(o connectOptions, resolve smartproxy.Resolver, t *term, logf func(string, ...any), history *hostAggregate) (*front.Fronter, string) {
	if o.noFront {
		return nil, "off (-no-front)"
	}
	ca, trusted := loadFrontCA()
	switch {
	case ca == nil:
		return nil, "off - optional: `ktest ca -install` lets Google, YouTube and Meta sites use domain fronting"
	case !trusted && !o.forceFront:
		return nil, "off - the system does not trust the ktest CA yet (`ktest ca -install`)"
	}
	fams := front.DefaultFamilies()
	if text, err := os.ReadFile(filepath.Join(o.base, "profiles", "fronts.txt")); err == nil {
		if extra, perr := front.ParseFronts(string(text)); perr != nil {
			t.Note("skipped profiles/fronts.txt: %v", perr)
		} else {
			fams = front.WithFronts(fams, extra)
		}
	}
	f := front.New(front.Config{
		CA: ca, Families: fams, Resolve: resolve, Logf: logf,
		// Edges `ktest scan` verified on this network are tried first.
		PreferredEdges: frontPreferredEdges(context.Background()),
		OnTrouble:      func(msg string) { t.Line(toneWarn, "%s", msg) },
		OnSession: func(si front.SessionInfo) {
			if history != nil && history.add(si) {
				t.Line(toneWarn, "%-26s %s", si.Host, t.Yellow("fronted connection received nothing back")+t.Dim("  via "+si.Front))
			}
		},
	})
	if missing := caMissing(ca); len(missing) > 0 {
		return f, "on, but the CA predates " + strings.Join(firstN(missing, 3), ", ") + " - run `ktest ca -renew` to cover them"
	}
	return f, "on - Google, YouTube, X, Meta, Discord and Fastly-hosted sites can use fronting / ECH"
}

// tunRetryDelay is bounded so a failed first-use TUN does not require a
// manual disconnect/reconnect, but persistent adapter failures never loop.
func tunRetryDelay(attempt int) time.Duration {
	if attempt <= 1 {
		return 10 * time.Second
	}
	return 30 * time.Second
}

// exitReady is when an exit-only mode carries traffic: Aether takes any
// working WARP (an Iran-located one serves ordinary sites, never AI); the
// other exit-only modes still need a verified foreign exit.
func exitReady(mode ConnectionMode, p *smartproxy.Proxy) bool {
	// Aether and Windscribe-through-Aether need a working WARP carrier; its
	// location only matters for AI, which the policy gates per host.
	if mode == ModeAether || mode == ModeWindscribeAether {
		return p.HasWorkingExit()
	}
	return p.HasVerifiedExit()
}

// exitReadyNote says what kind of exit exitReady found.
func exitReadyNote(mode ConnectionMode, p *smartproxy.Proxy) string {
	if p.HasVerifiedExit() {
		return "exit outside Iran available"
	}
	if mode == ModeAether {
		return "WARP exit available (Cloudflare reports country IR, which for WARP is not the exit location)"
	}
	if mode == ModeWindscribeAether {
		return "WARP carrier ready; connect Windscribe now"
	}
	return "exit available"
}

func waitForVerifiedExit(ctx context.Context, p *smartproxy.Proxy) bool {
	return waitForExit(ctx, p.HasVerifiedExit)
}

func waitForExit(ctx context.Context, ready func() bool) bool {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
	return ctx.Err() == nil
}

// windscribeShouldWaitForDisconnect distinguishes observation from transport
// startup. Unknown CLI status is not VPN authentication and must not prevent
// launching the local Aether SOCKS carrier. Explicit packet-filter mode still
// needs a known state because it can change system-wide packet behavior.
func windscribeShouldWaitForDisconnect(mode ConnectionMode, state windscribeState, packetEnabled bool) bool {
	if state == windscribeConnected || state == windscribeConnecting {
		return true
	}
	return state == windscribeUnknown && packetEnabled && mode.isWindscribe()
}
