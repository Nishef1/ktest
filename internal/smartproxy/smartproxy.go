package smartproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/sockswire"
)

type Upstream struct {
	Name     string
	Addr     string
	LocalDNS bool
	Send     func(c net.Conn, flight []byte) error
	// Dial is an optional local packet-desync dialer. Trusted DNS and the
	// destination policy are applied before it receives an address.
	Dial        func(context.Context, string, string) (net.Conn, error)
	Network     string
	SoftResolve bool
	Rank        int
	Match       func(host string) bool
	Exit        bool
	TCPOnly     bool
	// AIEligible means the remote exit IP was independently checked as non-Iran.
	// An external SOCKS listener opening is not sufficient to set this flag.
	AIEligible bool
	IPv6Exit   bool
	// LocalBypass is reserved for local anti-DPI SOCKS cores that dial the
	// destination themselves via the user's network, never via a foreign exit.
	// It is NOT inferred from a loopback address, which can hide a VPN.
	LocalBypass bool
	Late        bool
	Takeover    func(ctx context.Context, host, port string, flight []byte) (Session, error)
	Family      string
	Via         string
}

type Session interface {
	Serve(client net.Conn, flight []byte) error
	Close()
}

type Config struct {
	DirectQUIC     bool
	TelegramDetour bool
	DetourDial     func(ctx context.Context, network, address string) (net.Conn, error)

	Split *SplitPolicy // explicit Android session bypass; nil preserves original routing
	// DestinationFamily governs managed application destinations, not the
	// native tunnel's gateway, loopback IPC, or encrypted DNS bootstrap.
	// Empty and "both" preserve the existing adaptive dual-stack behavior.
	DestinationFamily string
	Upstreams         []Upstream
	// ExitOnly forces matched names to use only verified foreign exits.
	// If none is present, fail closed instead of silently revealing the ISP IP.
	ExitOnly     func(string) bool
	ExitRequired func(string) bool
	// VerifyExit rechecks a previously eligible exit using a neutral destination.
	// Protected connections wait for a fresh successful check before dialing.
	VerifyExit    func(context.Context, Upstream) error
	VerifyCarrier func(context.Context, Upstream) error
	ExitVerifyTTL time.Duration
	// PreferVerifiedExit is useful for bootstrapping TCP VPN protocols: try an
	// already checked foreign proxy before a misleading raw TCP/IP connection.
	PreferVerifiedExit bool
	// RejectExits is defense-in-depth for Windscribe's local-only mode.
	// Both initial and dynamically added foreign routes are refused.
	RejectExits bool
	// LocalOnly forbids any path other than explicitly marked local anti-DPI
	// SOCKS cores or built-in ClientHello modifiers on direct connections.
	LocalOnly bool
	// NativeLocalProfile delegates the original SOCKS destination and byte
	// stream to one pinned loopback profile. Its own routing and DNS policy
	// must not be replaced by Go's adaptive race or foreign-exit policy.
	NativeLocalProfile bool
	// FixedExit skips TLS inspection for modes with a fixed exit policy.
	FixedExit bool
	// Stagger bounds the preferred path's head start before the small fallback wave.
	Stagger time.Duration
	// MaxParallel bounds speculative TLS attempts; zero retains full hedging.
	MaxParallel int
	// MaxSpeculativeAttempts limits simultaneous TLS route probes across
	// all connections of this proxy, not established application streams.
	MaxSpeculativeAttempts int
	// MaxConnections bounds accepted SOCKS control connections across all
	// listeners of this proxy. Zero uses the conservative default.
	MaxConnections   int
	ConnectTimeout   time.Duration
	FirstByteTimeout time.Duration
	StallTimeout     time.Duration
	CutTimeout       time.Duration
	PreferIPv6       bool
	IPv6Routable     func() bool
	IPv6Healthy      func(context.Context) bool
	VerifyAddress    func(context.Context, string) AddressVerdict
	ProbeEdge        func(context.Context, string) bool
	KnownEdges       []string
	ProbeShape       func(context.Context, string, string, Shape) error
	// MemoryTTL bounds exact host:port history and initial sibling hints.
	MemoryTTL time.Duration
	// RecheckInterval lets live Balanced/Fast traffic occasionally try an
	// eligible alternative to a healthy learned winner. No background probes,
	// DNS changes or additional traffic are generated. Negative disables it.
	RecheckInterval time.Duration
	// HistoryFile stores hashed destination hints in app-private storage.
	// HistoryKey isolates networks and modes; history never authorizes exits.
	HistoryFile string
	HistoryKey  string
	// EnsureExit starts/coalesces managed discovery only when a destination
	// needs it. It must honor cancellation and return only after verification.
	EnsureExit func(context.Context) error
	// RecoverPinnedExit permits mixed modes to recover after the selected
	// process is removed. A healthy session never rotates its protected exit.
	RecoverPinnedExit bool
	Resolve           Resolver
	Resolve6          Resolver
	LookupDirect      func(ctx context.Context, network, host string) ([]netip.Addr, error)
	MapHost           func(host string) []netip.Addr
	// ExchangeDNS forwards complete DNS messages over an encrypted transport.
	// UDP port 53 is intercepted here and never sent to the system resolver.
	ExchangeDNS func(context.Context, []byte) ([]byte, error)
	// RecoverIPHostSNI: Android HEV sends the original destination as an IP,
	// unlike Windows sing-box fake-IP DNS. Only when explicitly enabled can a
	// valid ClientHello SNI recover the target name for routing and fronting.
	RecoverIPHostSNI bool
	KeepHost         bool
	LogLine          func(string)
	Logf             func(format string, args ...any)
	// OnEvent reports raced outcomes and unverified local TCP establishment;
	// it must not block.
	OnEvent func(Event)
}

// Event reports a connection outcome, or unverified TCP establishment.
type Event struct {
	UDP         bool // association/result only; no payload, host logging or per-datagram event
	Host        string
	Site        string // grouped domain for aggregate reporting; never the exact history key
	Port        string
	TLSResponse bool // a complete, structurally valid ServerHello was received
	Prepared    bool // takeover prepared; application TLS acceptance is still pending
	EarlyClose  bool // route ended before post-hello response data; not a second request
	Path        string
	Egress      string // route class; never a fabricated destination-observed IP
	Took        time.Duration
	ConnectMS   int64 // destination TCP/SOCKS establishment, excluding TLS response
	OK          bool
	Err         string
	// TCPOnly means only the upstream TCP/SOCKS handshake succeeded. It must
	// not be counted as an answered application connection or a working VPN.
	TCPOnly  bool
	Rejected bool
	Failure  string
	Stall    bool
	Blocked  bool
}

func (c *Config) defaults() {
	if c.MaxSpeculativeAttempts <= 0 {
		c.MaxSpeculativeAttempts = 64
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 1024
	}
	if c.ExitVerifyTTL <= 0 {
		c.ExitVerifyTTL = 5 * time.Minute
	}
	if c.Stagger <= 0 {
		c.Stagger = 300 * time.Millisecond
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = 5 * time.Second
	}
	if c.FirstByteTimeout <= 0 {
		c.FirstByteTimeout = 5 * time.Second
	}
	if c.StallTimeout <= 0 {
		c.StallTimeout = 4 * time.Second
	}
	if c.IPv6Routable == nil {
		c.IPv6Routable = ipv6Routable
	}
	if c.IPv6Healthy == nil {
		c.IPv6Healthy = ipv6Healthy
	}
	if c.CutTimeout <= 0 {
		c.CutTimeout = 3 * time.Second
	}
	if c.ProbeEdge == nil {
		c.ProbeEdge = probeEdge
	}
	if c.ProbeShape == nil {
		c.ProbeShape = probeShape
	}
	if c.MemoryTTL <= 0 {
		c.MemoryTTL = 24 * time.Hour
	}
	if c.RecheckInterval == 0 {
		c.RecheckInterval = 10 * time.Minute
	}
}

type Stat struct {
	Name     string
	Wins     int
	Failures int
	AvgMS    int64
}

type upstreamState struct {
	Upstream
	carrierMu      sync.Mutex
	carrierUntil   time.Time
	wins, fails    int
	ewmaMS         float64
	verifiedUntil  atomic.Int64
	familyVerified bool // protected by verifyMu; generic startup proof does not certify a forced family
	verifyMu       sync.Mutex
	verifyErr      error
	retryAfter     time.Time
	family         string
}

type memo struct {
	name string
	at   time.Time
}

type Proxy struct {
	edges            edgePool
	search           shapeSearch
	cfg              Config
	connections      chan struct{}
	traffic          clientTraffic
	attemptSlots     chan struct{}
	mu               sync.Mutex
	ups              []*upstreamState
	mem              map[string]*destinationMemory
	hints            map[string]memo
	historyUpdates   uint64
	historyChanged   chan struct{}
	started          time.Time // do not challenge a cached winner during cold startup
	lastRecheck      time.Time // cap exploration across all destinations
	saved            map[string]savedDestination
	exitGeneration   uint64
	quicWinners      map[string]savedOpener
	quicSilent       map[string]time.Time
	quicAnswered     map[netip.Prefix]bool
	quicHealth       map[string]quicHealth
	quicCounts       QUICCounts
	cutAddresses     map[string]time.Time
	wholeAddresses   map[string]time.Time
	ipv6Known        map[string]*ipv6Name
	ipv6Failures     int
	ipv6Until        time.Time
	exitIPv6Skip     map[string]time.Time
	exitIPv6Failures int
	exitIPv6Until    time.Time
	directIPv6       atomic.Int64
	directIPv4       atomic.Int64
	cutting          time.Time
	verifying        map[string]bool
	hunting          map[string]bool
	warmed           map[string]time.Time
	barren           map[string]time.Time
	verdicts         chan struct{}
	verifyTurn       int
	aiPinned         string          // first working AI exit stays selected until this session ends
	bootstrapPinned  string          // legacy verified foreign-exit dialer; never used for local bypass
	localAttempts    map[string]memo // last local method attempted per exact host:port
	priors           map[FailureKind]*familyPrior
	resolved         resolvedNames
}

func allowedLocalOnly(u Upstream) bool {
	if u.Exit || u.Takeover != nil {
		return false
	}
	if u.LocalBypass && u.Addr != "" {
		host, _, err := net.SplitHostPort(u.Addr)
		if err != nil {
			return false
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	// An ordinary direct connection has no Send function; it is forbidden.
	// A built-in TLS ClientHello modification uses the ISP's own network.
	return u.Addr == "" && u.Send != nil
}

func nativeLocalUpstream(u Upstream) bool {
	return u.LocalBypass && u.Addr != "" && !u.LocalDNS && !u.AIEligible &&
		u.Send == nil && u.Dial == nil && u.Match == nil && allowedLocalOnly(u)
}

func New(cfg Config) (*Proxy, error) {
	if cfg.NativeLocalProfile {
		if !cfg.LocalOnly || !cfg.RejectExits || cfg.ExitOnly != nil || cfg.ExitRequired != nil ||
			cfg.EnsureExit != nil || len(cfg.Upstreams) != 1 ||
			!nativeLocalUpstream(cfg.Upstreams[0]) {
			return nil, errors.New("native local profile requires exactly one trusted loopback SOCKS route")
		}
	}
	if !ValidDestinationFamily(cfg.DestinationFamily) {
		return nil, errors.New("destination IP family must be both, ipv4 or ipv6")
	}
	if cfg.DestinationFamily == "" {
		cfg.DestinationFamily = "both"
	}
	if cfg.Split != nil {
		if cfg.NativeLocalProfile || cfg.ExchangeDNS == nil {
			return nil, errors.New("split routing needs the Go packet DNS path")
		}
		cfg.ExchangeDNS = cfg.Split.exchange(cfg.ExchangeDNS)
	}
	if cfg.DestinationFamily != "both" {
		if cfg.Resolve == nil && cfg.DestinationFamily == "ipv4" ||
			cfg.Resolve6 == nil && cfg.DestinationFamily == "ipv6" {
			return nil, errors.New("single-family mode requires a trusted resolver for the selected family")
		}
		cfg.ExchangeDNS = familyDNS(cfg.DestinationFamily, cfg.ExchangeDNS)
		if cfg.HistoryKey != "" {
			cfg.HistoryKey += ":" + cfg.DestinationFamily
		}
	}
	if len(cfg.Upstreams) == 0 && cfg.ExitOnly == nil && cfg.ExitRequired == nil {
		return nil, errors.New("at least one upstream is required")
	}
	cfg.defaults()
	p := &Proxy{cfg: cfg, connections: make(chan struct{}, cfg.MaxConnections), attemptSlots: make(chan struct{}, cfg.MaxSpeculativeAttempts), mem: map[string]*destinationMemory{}, hints: map[string]memo{}, priors: map[FailureKind]*familyPrior{}, started: time.Now()}
	seen := map[string]bool{}
	for _, u := range cfg.Upstreams {
		if cfg.RejectExits && u.Exit {
			return nil, fmt.Errorf("foreign exit %q prohibited by local-only mode", u.Name)
		}
		if cfg.LocalOnly && !allowedLocalOnly(u) {
			return nil, fmt.Errorf("nonlocal/plain route %q prohibited by Windscribe local-only mode", u.Name)
		}
		if u.Name == "" || seen[u.Name] {
			return nil, fmt.Errorf("upstream names must be unique and non-empty (%q)", u.Name)
		}
		seen[u.Name] = true
		state := newUpstreamState(u)
		if u.AIEligible {
			state.verifiedUntil.Store(time.Now().Add(cfg.ExitVerifyTTL).UnixNano())
		}
		p.ups = append(p.ups, state)
		if u.Exit {
			p.exitGeneration++
		}
	}
	p.loadHistory()
	if p.cfg.HistoryFile != "" && p.cfg.HistoryKey != "" {
		p.historyChanged = make(chan struct{}, 1)
	}
	return p, nil
}

func (p *Proxy) logf(format string, args ...any) {
	if p.cfg.Logf != nil {
		p.cfg.Logf(format, args...)
	}
	if p.cfg.LogLine != nil {
		p.cfg.LogLine(fmt.Sprintf(format, args...))
	}
}

func (p *Proxy) Stats() []Stat {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Stat, 0, len(p.ups))
	for _, u := range p.ups {
		out = append(out, Stat{Name: u.Name, Wins: u.wins, Failures: u.fails, AvgMS: int64(u.ewmaMS)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Wins > out[j].Wins })
	return out
}

// HasVerifiedExit reports whether a foreign TCP exit has been verified.
// Opening an arbitrary local SOCKS port or reaching a web front is not enough.
func (p *Proxy) HasVerifiedExit() bool {
	_, verified := p.ExitCounts()
	return verified > 0
}

// ExitCounts reports registered exits and those independently geo-verified.
func (p *Proxy) ExitCounts() (total, verified int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.ups {
		if u.Exit {
			total++
			if u.AIEligible && (p.cfg.VerifyExit == nil || time.Now().UnixNano() < u.verifiedUntil.Load()) {
				verified++
			}
		}
	}
	return
}

// Remove unregisters a dead external exit without breaking active sessions
// which already own a net.Conn. Future connections can no longer select it.
func (p *Proxy) Remove(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, u := range p.ups {
		if u.Name == name {
			if u.Exit {
				p.exitGeneration++
			}
			p.ups = slices.Delete(p.ups, i, i+1)
			break
		}
	}
	for _, m := range p.mem {
		delete(m.routes, name)
		if m.winner == name {
			m.winner = ""
		}
		if m.challenger == name {
			m.challenger, m.challengeWins = "", 0
		}
	}
	for host, hint := range p.hints {
		if hint.name == name {
			delete(p.hints, host)
		}
	}
	// Strict modes retain a dead pin. Mixed modes explicitly permit recovery
	// after removal, while every healthy protected exit remains pinned.
	// Windscribe's outer carrier may recover after a dead core; its own
	// authenticated VPN retains ownership of application identity.
	if p.bootstrapPinned == name {
		p.bootstrapPinned = ""
	}
	if p.cfg.RecoverPinnedExit && p.aiPinned == name {
		p.aiPinned = ""
	}
}

func (p *Proxy) ExitCarriers() ([]string, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var addrs []string
	for _, u := range p.ups {
		if u.Exit && u.Addr != "" {
			addrs = append(addrs, u.Addr)
		}
	}
	return addrs, p.exitGeneration
}

// HasLocalBypass reports whether an explicitly trusted local anti-DPI SOCKS
// listener is registered. It does not prove that Windscribe's handshake works.
func (p *Proxy) HasLocalBypass() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.ups {
		if u.LocalBypass && !u.Exit && u.Takeover == nil && u.Addr != "" {
			return true
		}
	}
	return false
}

// DialLocalBypass is the only authorized Windscribe bootstrap dialer. It
// rejects direct/plain and all exits, Tor, Aether, Psiphon, and takeover
// fronting. The core must be a ktest-managed local TCP DPI bypass. A successful
// SOCKS reply only confirms upstream TCP connectivity, not a VPN handshake.
func (p *Proxy) DialLocalBypass(ctx context.Context, host, port string) (net.Conn, error) {
	return p.dialLocalBypass(ctx, host, port, true)
}

// DialWindscribeCarrier uses the same local-only policy and retry rotation,
// but leaves feed reporting to the outer WStunnel/Stealth race.
func (p *Proxy) DialWindscribeCarrier(ctx context.Context, host, port string) (net.Conn, error) {
	return p.dialLocalBypass(ctx, host, port, false)
}

func (p *Proxy) dialLocalBypass(ctx context.Context, host, port string, report bool) (net.Conn, error) {
	if p.exitOnly(host) {
		return nil, errors.New("this destination is exit-only and cannot use the local bridge")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	var candidates []*upstreamState
	for _, u := range p.ups {
		if !u.LocalBypass || u.Via != "" || !allowedLocalOnly(u.Upstream) || u.Addr == "" || (u.Match != nil && !u.Match(host)) {
			continue
		}
		candidates = append(candidates, u)
	}
	if len(candidates) == 0 {
		p.mu.Unlock()
		return nil, errors.New("Windscribe: no local IP-preserving anti-DPI TCP path; no foreign exit will be used")
	}
	// Use stable candidate order, not scores from incidental TLS/API traffic.
	// Each new CONNECT is an independent attempt: a SOCKS acknowledgement
	// cannot tell us whether the opaque VPN protocol will subsequently work.
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].Rank < candidates[j].Rank })
	key := net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), port)
	if last, ok := p.localAttempts[key]; ok && time.Since(last.at) < p.cfg.MemoryTTL {
		for i, u := range candidates {
			if u.Name == last.name {
				candidates = append(candidates[i+1:], candidates[:i+1]...)
				break
			}
		}
	}
	if p.localAttempts == nil {
		p.localAttempts = make(map[string]memo)
	}
	// Reserve before dialing so simultaneous CONNECTs do not all pick the
	// first method. A failed TCP dial advances to the remaining candidates.
	p.localAttempts[key] = memo{name: candidates[0].Name, at: time.Now()}
	p.mu.Unlock()
	var lastErr error
	for i, u := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i > 0 {
			p.mu.Lock()
			p.localAttempts[key] = memo{name: u.Name, at: time.Now()}
			p.mu.Unlock()
		}
		began := time.Now()
		conn, err := p.dial(ctx, u, host, port)
		if err != nil {
			p.recordFailure(u, host, port, err, time.Since(began))
			lastErr = err
			continue
		}
		p.logf("Windscribe CONNECT %s:%s accepted via local anti-DPI %s (destination/VPN negotiation not yet verified)", host, port, u.Name)
		if report {
			p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: u.Name, Took: time.Since(began), TCPOnly: true})
		}
		return conn, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("all local Windscribe DPI bypass paths failed TCP CONNECT: %w", lastErr)
	}
	return nil, errors.New("all local Windscribe DPI bypass paths failed TCP CONNECT")
}

// DialWindscribeLocal is retained as a compatibility alias for existing
// callers and tests. All policy checks and per-destination rotation live in one
// strict, loopback-only local anti-DPI implementation.
func (p *Proxy) DialWindscribeLocal(ctx context.Context, host, port string) (net.Conn, error) {
	return p.DialLocalBypass(ctx, host, port)
}

// DialVerifiedExit is a separate verified foreign TCP transport. Windscribe's
// local-only HTTP proxy never calls it. It waits until the foreign SOCKS
// upstream acknowledges a connection to the destination. No direct,
// ByeDPI, Xray-fragment or fronting fallback is allowed for this transport.
// After the first real TCP connection, the chosen exit stays pinned for this
// session to prevent accidental mid-session route/identity switching.
func (p *Proxy) DialVerifiedExit(ctx context.Context, host, port string) (net.Conn, error) {
	return p.dialManagedExit(ctx, host, port, true)
}

func (p *Proxy) DialExitCarrier(ctx context.Context, host, port string) (net.Conn, error) {
	if p.exitOnly(host) {
		return p.DialVerifiedExit(ctx, host, port)
	}
	return p.dialManagedExit(ctx, host, port, false)
}

func (p *Proxy) dialManagedExit(ctx context.Context, host, port string, foreign bool) (net.Conn, error) {
	p.mu.Lock()
	pinned := p.bootstrapPinned
	p.mu.Unlock()
	candidates := p.order(host, port)
	var lastErr error
	any := false
	for _, u := range candidates {
		if !u.Exit || (foreign && !u.AIEligible) || (pinned != "" && u.Name != pinned) {
			continue
		}
		any = true
		var verification error
		if foreign {
			verification = p.verifyExit(ctx, u)
		} else {
			verification = p.verifyCarrier(ctx, u)
		}
		if err := verification; err != nil {
			lastErr = err
			continue
		}
		began := time.Now()
		conn, err := p.dial(ctx, u, host, port)
		if err != nil {
			p.recordFailure(u, host, port, err, time.Since(began))
			lastErr = err
			continue
		}
		p.mu.Lock()
		if p.bootstrapPinned == "" {
			p.bootstrapPinned = u.Name
		}
		accepted := p.bootstrapPinned == u.Name
		p.mu.Unlock()
		if !accepted {
			_ = conn.Close()
			continue
		}
		if !p.record(u, host, port, true, time.Since(began)) {
			_ = conn.Close()
			lastErr = errors.New("foreign exit changed while connecting")
			continue
		}
		p.logf("Foreign transport CONNECT %s:%s carried through verified exit %s", host, port, u.Name)
		p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: u.Name, Took: time.Since(began), TCPOnly: true})
		return conn, nil
	}
	if !any {
		if foreign {
			return nil, errors.New("foreign transport blocked: no verified foreign TCP exit")
		}
		return nil, errors.New("foreign transport blocked: no eligible verified exit carrier")
	}
	if lastErr != nil {
		return nil, fmt.Errorf("verified exit is unreachable: %w", lastErr)
	}
	return nil, errors.New("Windscribe bootstrap exit changed; reconnect ktest explicitly to select another")
}

func (p *Proxy) Serve(ctx context.Context, l net.Listener) error {
	return p.ServeWith(ctx, l, ListenerPolicy{})
}

func (p *Proxy) ServeWith(ctx context.Context, l net.Listener, policy ListenerPolicy) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	var handlers sync.WaitGroup
	defer func() {
		cancel()
		stop()
		_ = l.Close()
		handlers.Wait()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if !policy.Admits(c.RemoteAddr()) {
			_ = c.Close()
			continue
		}
		// Admission is shared by normal and diagnostic listeners. Refuse
		// excess connections before allocating a handler or UDP association.
		select {
		case p.connections <- struct{}{}:
			handlers.Go(func() {
				defer func() { <-p.connections }()
				p.handleWith(ctx, &meteredConn{Conn: c, traffic: &p.traffic}, policy)
			})
		default:
			_ = c.Close()
		}
	}
}

func (p *Proxy) handle(ctx context.Context, client net.Conn) {
	p.handleWith(ctx, client, ListenerPolicy{})
}

func (p *Proxy) handleWith(ctx context.Context, client net.Conn, policy ListenerPolicy) {
	defer client.Close()
	rawClient := client
	stopClient := context.AfterFunc(ctx, func() { _ = rawClient.Close() })
	defer stopClient()
	command, host, port, err := socksCommandWith(client, policy)
	if err != nil {
		return
	}
	if command == 3 {
		p.serveUDP(ctx, client, host, port)
		return
	}
	// Reject incompatible literal destinations before SOCKS acknowledges.
	// Port 53 is a local DNS interception endpoint, not an application route.
	if !(port == "53" && p.cfg.ExchangeDNS != nil) && !p.familyAllows(host) {
		_, _ = client.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Blocked: true, Err: "destination IP family is prohibited"})
		return
	}
	if port != "53" {
		name, family, direct, reject := p.cfg.Split.target(host)
		if reject {
			_, _ = client.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		if direct {
			p.serveSplitTCP(ctx, client, name, port, family)
			return
		}
		if mapped := p.mappedAddress(host); mapped != "" {
			ctx = context.WithValue(ctx, dialAddrKey{}, mapped)
			if p.cfg.FixedExit {
				host = mapped
			}
		}
	}
	if p.cfg.NativeLocalProfile && !(port == "53" && p.cfg.ExchangeDNS != nil) {
		p.serveNativeLocal(ctx, client, host, port)
		return
	}
	if p.cfg.FixedExit && !(port == "53" && p.cfg.ExchangeDNS != nil) {
		p.serveFixedExit(ctx, client, host, port)
		return
	}
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if port == "53" && p.cfg.ExchangeDNS != nil {
		p.serveDNSStream(ctx, client)
		return
	}
	identityRequired := p.cfg.ExitOnly != nil && !p.exitOnly(host) && !p.exitRequired(host)
	firstByteWait := 400 * time.Millisecond
	if identityRequired {
		firstByteWait = 2 * time.Second
	}
	flight, extra, err := readFirstFlight(client, firstByteWait)
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Err: err.Error()})
		}
		return
	}
	if len(flight) == 0 && identityRequired {
		p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Err: "No client identity received; server-first traffic requires a verified foreign-only mode"})
		return
	}
	if len(extra) > 0 {
		client = &pendingConn{Conn: client, pending: extra}
	}
	var win winner
	if isTLSFlight(flight) {
		name := p.nameFor(host, flight)
		if ip := net.ParseIP(host); ip != nil && !Bogus(ip) && p.cfg.ExitOnly != nil && !p.cfg.ExitOnly(name) &&
			ClientHelloOffersECH(flight) && p.hiddenTargetProtected(host) {
			p.resolved.markHidden(host, time.Now())
			p.logf("%s offers ECH with a hidden name; routing it as protected", host)
			name = host
		}
		if ip := net.ParseIP(host); ip != nil && name != host && (!Bogus(ip) || p.mappedAddress(name) != "") {
			ctx = context.WithValue(ctx, dialAddrKey{}, host)
		}
		host = name
		win, err = p.race(ctx, host, port, flight)
	} else {
		began := time.Now()
		win, err = p.plain(ctx, host, port, flight)
		if ctx.Err() == nil {
			e := Event{Host: host, Port: port, Site: siteKey(host), Path: win.path, Took: time.Since(began)}
			if err != nil {
				e.Err = err.Error()
			} else {
				e.OK = len(win.first) > 0
				e.TCPOnly = !e.OK
			}
			p.emit(ctx, e)
		}
	}
	if err != nil {
		p.logf("%s:%s no path answered: %v", host, port, err)
		return
	}
	stopWinner := context.AfterFunc(ctx, win.release)
	defer stopWinner()
	if win.sess != nil {
		defer win.sess.Close()
		if err := win.sess.Serve(client, flight); err != nil {
			p.rejectTakeover(host, port, win.path)
			p.logf("%s:%s %s: %v", host, port, win.path, err)
			p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: win.path, Err: err.Error(), Rejected: true})
		}
		return
	}
	defer win.conn.Close()
	if p.localRoute(win.path) {
		p.countFamily(serverAddress(win.conn))
	}
	if len(win.first) > 0 {
		if _, err := client.Write(win.first); err != nil {
			return
		}
	}
	var watch *stallWatch
	if win.tls {
		watch = &stallWatch{after: p.cfg.StallTimeout, onStall: func() { p.observeStall(ctx, host, port, win.path) }}
	}
	server := win.conn
	var records *recordWatch
	if win.tls && p.localRoute(win.path) {
		records = &recordWatch{Conn: win.conn, wait: p.cfg.CutTimeout}
		records.onCut = func() {
			if ctx.Err() == nil {
				p.observeCut(ctx, host, port, win.path, serverAddress(win.conn))
			}
		}
		if address := serverAddress(win.conn); p.trickRoute(win.path) {
			records.whole = func() { p.noteWhole(address) }
		}
		records.track(win.first)
		records.watch(win.conn)
		defer records.release()
		server = records
	}
	result := pipeWatch(client, server, watch)
	if !win.tls || ctx.Err() != nil {
		return
	}
	if records != nil && records.cut.Load() {
		return
	}
	p.observeRelay(ctx, host, port, win.path, result)
}

// serveFixedExit retains routing, authorization and family checks without
// reading application bytes or claiming CONNECT success before upstream dial.
func (p *Proxy) serveFixedExit(ctx context.Context, client net.Conn, host, port string) {
	began := time.Now()
	win, err := p.plain(ctx, host, port, nil)
	if err != nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		if ctx.Err() == nil {
			p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Err: err.Error()})
		}
		return
	}
	defer win.release()
	stop := context.AfterFunc(ctx, win.release)
	defer stop()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: win.path, Took: time.Since(began), TCPOnly: true})
	pipe(client, win.conn)
}

// serveNativeLocal leaves protocol detection, FakeDNS, fragmentation and
// destination rewrites to the selected native profile. A SOCKS CONNECT
// success is still only local acceptance, not proof of Internet access.
func (p *Proxy) serveNativeLocal(ctx context.Context, client net.Conn, host, port string) {
	p.mu.Lock()
	var route *upstreamState
	if len(p.ups) == 1 && nativeLocalUpstream(p.ups[0].Upstream) {
		route = p.ups[0]
	}
	p.mu.Unlock()
	if route == nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	began := time.Now()
	conn, err := p.dial(ctx, route, host, port)
	if err != nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		if ctx.Err() == nil {
			p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: route.Name, Err: err.Error()})
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	p.emit(ctx, Event{Host: host, Port: port, Site: siteKey(host), Path: route.Name,
		Took: time.Since(began), TCPOnly: true})
	pipe(client, conn)
}

func (p *Proxy) nameFor(host string, flight []byte) string {
	if p.cfg.KeepHost {
		return host
	}
	if sni, _, ok := ParseClientHello(flight); ok && sni != "" && p.cfg.ExitOnly != nil && p.cfg.ExitOnly(sni) {
		return sni
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if sni, _, ok := ParseClientHello(flight); ok && sni != "" && net.ParseIP(sni) == nil {
		if Bogus(ip) || p.cfg.RecoverIPHostSNI {
			if Bogus(ip) {
				p.logf("%s is a block-page address; using the SNI %s instead", host, sni)
			}
			return sni
		}
	}
	return host
}

type outcome struct {
	u    *upstreamState
	win  winner
	took time.Duration
	err  error
}

type winner struct {
	conn        net.Conn
	first       []byte
	sess        Session
	tls         bool
	path        string
	connectTook time.Duration
}

func (w winner) release() {
	if w.conn != nil {
		_ = w.conn.Close()
	}
	if w.sess != nil {
		w.sess.Close()
	}
}

// race first tries the preferred path, then up to three concurrent candidates.
// Silent candidates expand to the configured speculative window.
// Managed exits are requested on demand and can join this same ClientHello.
func (p *Proxy) race(parent context.Context, host, port string, flight []byte) (winner, error) {
	began := time.Now()
	if err := parent.Err(); err != nil {
		return winner{}, err
	}
	order := p.order(host, port)
	if len(order) == 0 && p.cfg.EnsureExit != nil {
		exitCtx, stop := context.WithTimeout(parent, 45*time.Second)
		err := p.cfg.EnsureExit(exitCtx)
		stop()
		if err != nil {
			if parent.Err() == nil {
				p.emit(parent, Event{Host: host, Port: port, Site: siteKey(host), Took: time.Since(began), Err: err.Error()})
			}
			return winner{}, err
		}
		order = p.order(host, port)
	}
	if len(order) == 0 {
		err := fmt.Errorf("%s: no permitted foreign exit; protected site blocked (fail-closed)", host)
		p.emit(parent, Event{Host: host, Port: port, Site: siteKey(host), Took: time.Since(began), Err: err.Error(), Blocked: true})
		return winner{}, err
	}
	order = p.maybeRecheckRoute(host, port, order)
	remembered := p.rememberedName(host, port)
	recovering := p.recoveringBlackhole(host, port)
	var ordered, late []*upstreamState
	for _, u := range order {
		if u.Late && u.Name != remembered && !((p.cfg.PreferVerifiedExit || recovering) && u.Exit && u.AIEligible) {
			late = append(late, u)
		} else {
			ordered = append(ordered, u)
		}
	}
	if len(ordered) == 0 {
		ordered, late = late, nil
	}
	limit := len(ordered)
	order = append(ordered, late...)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan outcome, len(order)+8)
	var exitResult <-chan error
	exitRequested := false
	requestExit := func() {
		if exitRequested || p.cfg.EnsureExit == nil {
			return
		}
		exitRequested = true
		ready := make(chan error, 1)
		exitResult = ready
		go func() {
			exitCtx, stop := context.WithTimeout(ctx, 45*time.Second)
			defer stop()
			ready <- p.cfg.EnsureExit(exitCtx)
		}()
	}
	next, pending := 0, 0
	launch := func(n int) {
		for ; n != 0 && next < limit; n-- {
			u := order[next]
			next++
			pending++
			go func() {
				began := time.Now()
				w, err := p.attempt(ctx, u, host, port, flight)
				results <- outcome{u, w, time.Since(began), err}
			}()
		}
	}
	wave := p.firstWave(order[0], host, port)
	launch(1)
	timer := time.NewTimer(wave)
	defer timer.Stop()
	hedge := time.NewTimer(wave + 250*time.Millisecond)
	defer hedge.Stop()
	expanded := false
	parallel := p.cfg.MaxParallel
	if parallel <= 0 {
		parallel = len(order) + 8
	}
	refill := func() {
		if expanded {
			launch(max(parallel-pending, 0))
		} else {
			launch(max(min(3, parallel)-pending, 0))
		}
	}
	lateGate := time.NewTimer(lateAfter)
	defer lateGate.Stop()
	var lastErr error
	lastKind := KindNone
	priorTried := false
	localFailed := 0
	tryPrior := func(kind FailureKind) {
		family := p.priorFamily(host, port, kind)
		if priorTried || family == "" {
			return
		}
		priorTried = true
		var pref, rest []*upstreamState
		active := next
		for i, u := range order[next:] {
			if u.family == family {
				pref = append(pref, u)
			} else {
				rest = append(rest, u)
				if next+i < limit {
					active++
				}
			}
		}
		if family == FamilyExit {
			requestExit()
		}
		if len(pref) == 0 {
			return
		}
		p.logf("%s:%s showed %s; trying %s first (network prior)", host, port, kind, familyLabel(family))
		order = append(append(order[:next:next], pref...), rest...)
		limit = active + len(pref)
		launch(max(min(len(pref), parallel-pending), 0))
	}
	for pending > 0 || next < len(order) || exitResult != nil || (!exitRequested && p.cfg.EnsureExit != nil) {
		if pending == 0 && next >= limit && limit < len(order) {
			limit = len(order)
			expanded = true
			refill()
		}
		if pending == 0 && next >= len(order) {
			requestExit()
		}
		select {
		case <-parent.Done():
			go drain(results, pending)
			return winner{}, parent.Err()
		case <-lateGate.C:
			requestExit()
			// An available exit gets the next slot instead of waiting behind
			// every untested variant of an already silent local method.
			if next < limit && limit < len(order) {
				rest := append([]*upstreamState(nil), order[next:limit]...)
				order = append(append(order[:next:next], order[limit:]...), rest...)
			}
			limit = len(order)
			expanded = true
			refill()
		case err := <-exitResult:
			exitResult = nil
			if err != nil {
				lastErr = err
			} else {
				known := map[string]bool{}
				for _, u := range order {
					known[u.Name] = true
				}
				var added []*upstreamState
				for _, u := range p.order(host, port) {
					if u.Exit && !known[u.Name] {
						added = append(added, u)
					}
				}
				rest := append([]*upstreamState(nil), order[next:]...)
				order = append(append(order[:next:next], added...), rest...)
				limit = len(order)
			}
			expanded = true
			refill()
		case <-timer.C:
			refill()
		case <-hedge.C:
			expanded = true
			refill()
		case r := <-results:
			pending--
			if parent.Err() != nil {
				r.win.release()
				go drain(results, pending)
				return winner{}, parent.Err()
			}
			if r.err != nil {
				lastErr = fmt.Errorf("%s: %w", r.u.Name, r.err)
				if !r.u.Exit && r.u.Takeover == nil {
					localFailed++
				}
				kind := p.recordFailure(r.u, host, port, r.err, r.took)
				if kind.informative() {
					lastKind = kind
				}
				p.logf("%s:%s %s failed (%s): %v", host, port, r.u.Name, kind, r.err)
				tryPrior(kind)
				refill()
				continue
			}
			if !p.record(r.u, host, port, true, r.took) {
				r.win.release()
				lastErr = errors.New("route became ineligible while connecting")
				refill()
				continue
			}
			p.logf("%s:%s won by %s in %dms", host, port, r.u.Name, r.took.Milliseconds())
			p.emit(parent, Event{Host: host, Port: port, Site: siteKey(host), Path: r.u.Name, Took: time.Since(began), ConnectMS: r.win.connectTook.Milliseconds(), OK: true, TLSResponse: r.win.tls, Prepared: r.win.sess != nil})
			cancel()
			go drain(results, pending)
			r.win.path = r.u.Name
			if r.u.Exit && localFailed >= searchAfter && isTLSFlight(flight) {
				p.startSearch(parent, host, port)
			}
			return r.win, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream")
	}
	e := Event{Host: host, Port: port, Site: siteKey(host), Err: lastErr.Error()}
	if lastKind != KindNone {
		e.Failure = lastKind.String()
	}
	p.emit(parent, e)
	if localFailed >= searchAfter && isTLSFlight(flight) {
		p.startSearch(parent, host, port)
	}
	return winner{}, lastErr
}

const lateAfter = 3 * time.Second

func (p *Proxy) emit(ctx context.Context, e Event) {
	if p.cfg.OnEvent != nil {
		p.mu.Lock()
		for _, u := range p.ups {
			if u.Name == e.Path {
				switch {
				case u.Exit:
					e.Egress = "proxy exit"
				case u.Takeover != nil:
					e.Egress = "CDN route; IP unmeasured"
				case u.LocalBypass || u.Addr == "":
					e.Egress = "system route"
				default:
					e.Egress = "proxy route; IP unmeasured"
				}
				break
			}
		}
		p.mu.Unlock()
		p.cfg.OnEvent(e)
	}
}

// siteKey groups hosts for reporting and initial hints only. Exact routing
// history always uses host:port. This is an approximation of the registrable
// domain without a public-suffix list.
func siteKey(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	n := len(labels)
	if n <= 2 {
		return host
	}
	tld, sld := labels[n-1], labels[n-2]
	if len(tld) == 2 {
		switch sld {
		case "co", "com", "org", "net", "gov", "edu", "ac":
			return strings.Join(labels[n-3:], ".")
		}
	}
	return strings.Join(labels[n-2:], ".")
}

func drain(results <-chan outcome, pending int) {
	for ; pending > 0; pending-- {
		r := <-results
		r.win.release()
	}
}

// acquireAttempt is cancellation-aware: losing races cannot occupy slots.
func (p *Proxy) acquireAttempt(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.attemptSlots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-p.attemptSlots
			return err
		}
		return nil
	}
}

// attempt requires a complete, structurally valid ServerHello before selection.
func (p *Proxy) attempt(ctx context.Context, u *upstreamState, host, port string, flight []byte) (winner, error) {
	if err := p.acquireAttempt(ctx); err != nil {
		return winner{}, err
	}
	defer func() { <-p.attemptSlots }()
	if u.Takeover != nil {
		if p.singleFamily() {
			return winner{}, errors.New("fronting cannot enforce destination IP family")
		}
		tctx, cancel := context.WithTimeout(ctx, p.cfg.ConnectTimeout+p.cfg.FirstByteTimeout)
		defer cancel()
		sess, err := u.Takeover(tctx, host, port, flight)
		if err != nil {
			return winner{}, err
		}
		if ctx.Err() != nil {
			sess.Close()
			return winner{}, context.Canceled
		}
		return winner{sess: sess}, nil
	}
	dialBegan := time.Now()
	conn, err := p.dial(ctx, u, host, port)
	if err != nil {
		return winner{}, withKind(classifyConnect(err), err)
	}
	connectTook := time.Since(dialBegan)
	address := serverAddress(conn)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (winner, error) {
		if ctx.Err() == nil {
			p.noteIPv6(host, address, false)
		}
		stop()
		_ = conn.Close()
		return winner{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(p.cfg.FirstByteTimeout))
	send := u.Send
	if send == nil {
		send = func(c net.Conn, f []byte) error { _, err := c.Write(f); return err }
	}
	if err := send(conn, flight); err != nil {
		return fail(withKind(classifyAfterHello(err, 0, 0), err))
	}
	counted := &countingReader{r: conn}
	response, err := readServerHello(counted)
	if err != nil {
		if ctx.Err() != nil {
			return fail(err)
		}
		return fail(withKind(classifyAfterHello(err, counted.n, counted.first), err))
	}
	if !stop() {
		_ = conn.Close()
		return winner{}, context.Canceled
	}
	_ = conn.SetDeadline(time.Time{})
	p.noteIPv6(host, address, true)
	return winner{conn: conn, first: response, tls: true, connectTook: connectTook}, nil
}

func (p *Proxy) plain(ctx context.Context, host, port string, flight []byte) (winner, error) {
	// Connect before sending application data. Unknown protocols may carry
	// non-idempotent operations: never replay after any attempted write.
	w, err := p.plainAttempt(ctx, host, port)
	if err != nil && ctx.Err() == nil && p.cfg.EnsureExit != nil && !p.HasVerifiedExit() {
		exitCtx, stop := context.WithTimeout(ctx, 45*time.Second)
		err = p.cfg.EnsureExit(exitCtx)
		stop()
		if err == nil {
			w, err = p.plainAttempt(ctx, host, port)
		}
	}
	if err != nil {
		return winner{}, err
	}
	if len(flight) > 0 {
		stop := context.AfterFunc(ctx, w.release)
		_ = w.conn.SetWriteDeadline(time.Now().Add(p.cfg.FirstByteTimeout))
		n, writeErr := w.conn.Write(flight)
		_ = w.conn.SetWriteDeadline(time.Time{})
		if !stop() || ctx.Err() != nil || writeErr != nil || n != len(flight) {
			w.release()
			if ctx.Err() != nil {
				return winner{}, ctx.Err()
			}
			if writeErr == nil {
				writeErr = io.ErrShortWrite
			}
			return winner{}, writeErr
		}
	}
	return w, nil
}

func (p *Proxy) plainAttempt(ctx context.Context, host, port string) (winner, error) {
	all := p.order(host, port)
	var cands []*upstreamState
	for _, u := range all {
		if p.cfg.LocalOnly {
			// The in-process ClientHello cutters are direct TCP once passed a
			// non-TLS flight. They must never masquerade as an anti-DPI
			// method for raw OpenVPN traffic.
			if u.LocalBypass && !u.Exit && u.Addr != "" && u.Takeover == nil {
				cands = append(cands, u)
			}
			continue
		}
		if u.Takeover == nil && u.Via == "" && (u.Addr == "" || u.Exit) {
			cands = append(cands, u)
		}
	}
	// Raw OpenVPN/TCP traffic is not a TLS ClientHello. If an externally
	// verified path exists for Windscribe bootstrap, never race it against a
	// misleading direct TCP socket which can connect but drop later packets.
	if p.cfg.PreferVerifiedExit {
		var verified []*upstreamState
		for _, u := range cands {
			if u.Exit && u.AIEligible {
				verified = append(verified, u)
			}
		}
		if len(verified) > 0 {
			cands = verified
		}
	}
	if len(cands) == 0 && !p.cfg.LocalOnly { // no direct or exit path configured: use whatever relays
		for _, u := range all {
			if u.Takeover == nil {
				cands = append(cands, u)
			}
		}
	}
	var local, exits []*upstreamState
	for _, u := range cands {
		if u.Exit {
			exits = append(exits, u)
		} else {
			local = append(local, u)
		}
	}
	if len(local) > 0 && len(exits) == 0 {
		return p.dialLocal(ctx, local, host, port)
	}
	if len(local) == 0 || cands[0].Exit {
		return p.dialInTurn(ctx, cands, host, port)
	}
	return p.dialWithExitBehind(ctx, local, exits, host, port)
}

const plainHeadStart = 1200 * time.Millisecond

func (p *Proxy) dialWithExitBehind(ctx context.Context, local, exits []*upstreamState, host, port string) (winner, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type dialed struct {
		win winner
		err error
	}
	results := make(chan dialed, 2)
	pending := 0
	start := func(dial func(context.Context, []*upstreamState, string, string) (winner, error), list []*upstreamState) {
		pending++
		go func() {
			w, err := dial(ctx, list, host, port)
			results <- dialed{w, err}
		}()
	}
	start(p.dialLocal, local)
	head := time.NewTimer(plainHeadStart)
	defer head.Stop()
	exitStarted := false
	var lastErr error
	for pending > 0 {
		select {
		case <-head.C:
		case r := <-results:
			pending--
			if r.err == nil {
				cancel()
				go func(losers int) {
					for range losers {
						if loser := <-results; loser.err == nil {
							loser.win.release()
						}
					}
				}(pending)
				return r.win, nil
			}
			lastErr = r.err
		}
		if !exitStarted && ctx.Err() == nil {
			exitStarted = true
			start(p.dialInTurn, exits)
		}
	}
	return winner{}, lastErr
}

func (p *Proxy) dialInTurn(ctx context.Context, cands []*upstreamState, host, port string) (winner, error) {
	var lastErr error
	direct := map[string]error{}
	for _, u := range cands {
		began := time.Now()
		plainDirect := u.Addr == "" && u.Dial == nil && !u.Exit
		key := fmt.Sprint(u.Network, u.LocalDNS)
		if err := direct[key]; plainDirect && err != nil {
			p.recordFailure(u, host, port, err, 0)
			continue
		}
		conn, err := p.dial(ctx, u, host, port)
		if err != nil && plainDirect {
			direct[key] = err
		}
		if err != nil {
			if ctx.Err() != nil {
				return winner{}, ctx.Err()
			}
			p.recordFailure(u, host, port, err, time.Since(began))
			lastErr = fmt.Errorf("%s: %w", u.Name, err)
			continue
		}
		if !p.record(u, host, port, true, time.Since(began)) {
			_ = conn.Close()
			lastErr = errors.New("foreign exit changed while connecting")
			continue
		}
		return winner{conn: conn, path: u.Name}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream")
	}
	return winner{}, lastErr
}

func (p *Proxy) Add(u Upstream) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfg.NativeLocalProfile {
		return errors.New("native local profile routes are immutable for the session")
	}
	if u.Name == "" {
		return errors.New("upstream name is required")
	}
	if p.cfg.RejectExits && u.Exit {
		return errors.New("foreign exit is prohibited by local-only Windscribe mode")
	}
	if p.cfg.LocalOnly && !allowedLocalOnly(u) {
		return errors.New("nonlocal/plain route prohibited by Windscribe local-only mode")
	}
	for _, x := range p.ups {
		if x.Name == u.Name {
			return fmt.Errorf("upstream %q already exists", u.Name)
		}
	}
	state := newUpstreamState(u)
	if u.AIEligible {
		state.verifiedUntil.Store(time.Now().Add(p.cfg.ExitVerifyTTL).UnixNano())
	}
	p.ups = append(p.ups, state)
	if u.Exit {
		p.exitGeneration++
	}
	return nil
}

func (p *Proxy) dial(ctx context.Context, u *upstreamState, host, port string) (net.Conn, error) {
	conn, err := p.dialUpstream(ctx, u, host, port)
	if err != nil && ctx.Err() == nil && u.Exit && u.Addr != "" {
		noteCoreFailure(u.Addr)
	}
	return conn, err
}

func (p *Proxy) dialUpstream(ctx context.Context, u *upstreamState, host, port string) (net.Conn, error) {
	if p.exitOnly(host) {
		if !u.Exit || !u.AIEligible {
			return nil, errors.New("protected destination requires a verified foreign exit")
		}
		if err := p.verifyExit(ctx, u); err != nil {
			return nil, err
		}
	} else if p.exitRequired(host) {
		if !u.Exit {
			return nil, errors.New("this mode sends every destination through an exit")
		}
		verify := p.verifyCarrier
		if u.AIEligible {
			verify = p.verifyExit
		}
		if err := verify(ctx, u); err != nil {
			return nil, err
		}
	}
	name := host
	pinned := p.mappedAddress(name) != ""
	var answers []string
	if addr, ok := ctx.Value(dialAddrKey{}).(string); ok {
		host = addr
	}
	if u.Via != "" {
		host = u.Via
	}
	budget := p.connectBudget(u)
	dctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	d := net.Dialer{}
	network, resolver := "tcp", p.cfg.Resolve
	if u.Network == "tcp6" {
		network, resolver = "tcp6", p.cfg.Resolve6
	} else if u.Network == "tcp4" {
		network = "tcp4"
	}
	if p.singleFamily() && ctx.Value(dnsBootstrapKey{}) != true {
		if !p.familyAllows(host) {
			return nil, errors.New("destination IP family is prohibited")
		}
		network = "tcp4"
		if p.cfg.DestinationFamily == "ipv6" {
			network = "tcp6"
		}
		if u.Network == "tcp4" && network != "tcp4" || u.Network == "tcp6" && network != "tcp6" {
			return nil, errors.New("upstream does not support selected destination family")
		}
		var err error
		host, err = p.familyTarget(dctx, host)
		if err != nil {
			return nil, err
		}
	} else if (u.LocalDNS || u.Addr == "") && net.ParseIP(host) == nil {
		if resolver == nil && u.LocalBypass {
			return nil, errors.New("trusted DNS is required before connecting through a local anti-DPI proxy")
		}
		if resolver != nil {
			ips, err := p.resolveAll(dctx, resolver, host)
			switch {
			case err == nil:
				answers = ips
				host = ips[0]
				if !u.Exit && u.Takeover == nil && u.Via == "" {
					host = p.edgeFor(ctx, name, port, ips)
				}
			case u.LocalBypass:
				// Never let ciadpi fall back to the ISP resolver if the
				// trusted bootstrap DNS path failed. Its SOCKS listener
				// resolves domain-name CONNECT requests using system DNS.
				return nil, fmt.Errorf("trusted DNS failed for local bypass %s: %w", u.Name, err)
			case u.SoftResolve && ctx.Err() == nil:
				p.logf("%s: no trusted address (%v); %s resolves it itself", host, err, u.Name)
			case errors.Is(err, ErrPoisoned):
				return nil, err
			case ctx.Err() != nil:
				return nil, ctx.Err()
			default:
				p.logf("%s: no trusted address (%v); using the name as given", host, err)
			}
		}
	} else if !pinned && !u.Exit && u.Takeover == nil && u.Via == "" && host != name && net.ParseIP(host) != nil {
		host = p.edgeFor(ctx, name, port, []string{host})
	}
	if !pinned && !u.Exit && u.Takeover == nil && u.Via == "" && net.ParseIP(host) != nil {
		host = p.verified(ctx, name, port, host, answers)
	}
	if !pinned && u.Addr == "" && u.Dial == nil && !u.Exit && u.Takeover == nil && u.Via == "" && u.Network == "" {
		if six := p.preferIPv6(ctx, name, port, host); six != "" {
			sctx, scancel := context.WithTimeout(dctx, ipv6ConnectBudget)
			conn, err := d.DialContext(sctx, "tcp6", net.JoinHostPort(six, port))
			scancel()
			if err == nil {
				return conn, nil
			}
			if ctx.Err() == nil {
				p.noteIPv6(name, six, false)
			}
		}
	}
	if !pinned {
		if known, six := p.exitIPv6(dctx, u, name, port, host); six != "" {
			conn, err := DialVia(dctx, u.Addr, six, port, exitIPv6Budget)
			if err == nil {
				p.noteExitIPv6(known, true)
				return conn, nil
			}
			if ctx.Err() == nil {
				p.noteExitIPv6(known, false)
			}
		}
	}
	if u.Addr == "" {
		if u.Dial != nil {
			return u.Dial(dctx, network, net.JoinHostPort(host, port))
		}
		return d.DialContext(dctx, network, net.JoinHostPort(host, port))
	}
	conn, err := d.DialContext(dctx, "tcp", u.Addr)
	if err != nil {
		return nil, withKind(KindOther, err)
	}
	stop := context.AfterFunc(dctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(budget))
	if err := socksConnect(conn, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !stop() {
		_ = conn.Close()
		return nil, dctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func isTLSFlight(b []byte) bool {
	return len(b) >= 6 && b[0] == 0x16 && b[1] == 3 && b[5] == 0x01
}

func socksCommand(c net.Conn) (command byte, host, port string, err error) {
	return socksCommandWith(c, ListenerPolicy{})
}

func socksCommandWith(c net.Conn, policy ListenerPolicy) (command byte, host, port string, err error) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	defer c.SetDeadline(time.Time{})
	hdr := make([]byte, 2)
	if _, err = io.ReadFull(c, hdr); err != nil {
		return
	}
	if hdr[0] != 5 {
		return 0, "", "", errors.New("not SOCKS5")
	}
	methods := make([]byte, hdr[1])
	if _, err = io.ReadFull(c, methods); err != nil {
		return
	}
	if err = policy.authenticate(c, methods); err != nil {
		return 0, "", "", err
	}
	req := make([]byte, 4)
	if _, err = io.ReadFull(c, req); err != nil {
		return
	}
	if req[0] != 5 || req[2] != 0 || (req[1] != 1 && req[1] != 3) {
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, "", "", errors.New("invalid SOCKS request or unsupported command")
	}
	command = req[1]
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err = io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err = io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err = io.ReadFull(c, l); err != nil {
			return
		}
		if l[0] == 0 {
			_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
			return 0, "", "", errors.New("empty SOCKS hostname")
		}
		b := make([]byte, l[0])
		if _, err = io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, "", "", errors.New("unsupported address type")
	}
	pb := make([]byte, 2)
	if _, err = io.ReadFull(c, pb); err != nil {
		return
	}
	number := binary.BigEndian.Uint16(pb)
	if command == 1 && number == 0 {
		_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, "", "", errors.New("invalid SOCKS CONNECT port")
	}
	if policy.refuses(command, host) {
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, "", "", errors.New("this listener does not allow that request")
	}
	return command, host, strconv.Itoa(int(number)), nil
}

// socksConnect retains the internal name for existing callers and tests.
func socksConnect(c net.Conn, host, port string) error {
	return sockswire.Connect(c, host, port)
}

func DialVia(ctx context.Context, socksAddr, host, port string, timeout time.Duration) (net.Conn, error) {
	return sockswire.Dial(ctx, socksAddr, host, port, timeout)
}

func (p *Proxy) resolve(ctx context.Context, resolver Resolver, host string) (string, error) {
	ips, err := p.resolveAll(ctx, resolver, host)
	if err != nil {
		return "", err
	}
	return ips[0], nil
}

func (p *Proxy) resolveAll(ctx context.Context, resolver Resolver, host string) ([]string, error) {
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := resolver(rctx, host)
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if err == nil {
		err = errors.New("no address")
	}
	return nil, err
}

type dialAddrKey struct{}
