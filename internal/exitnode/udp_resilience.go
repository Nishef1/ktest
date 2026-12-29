package exitnode

// Clean-room UDP resilience helpers, written from scratch against the Go
// standard library only. By default they change nothing: live SOCKS
// ASSOCIATE traffic keeps the destination port and reply origin exactly as
// the core requested. Only an explicit opt-in (Mask.Resilience, parsed from
// the mask JSON "udpResilience" object) wires them into the live path:
// noise datagrams are resized out of a detected size-drop window, real
// payloads are resized only when ClampPayload is also set, and destination
// ports are rewritten only for destinations whose requested port is itself
// one of the configured candidate ports.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UDPProbeFunc reports whether one datagram of the given size, carrying
// nonce, was echoed back by the peer. A timeout is (false, nil); a hard
// transport error is (false, err).
type UDPProbeFunc func(ctx context.Context, size int, nonce []byte) (bool, error)

// SizeProbeResult is one size's probe outcome over Attempts tries.
type SizeProbeResult struct {
	Size     int
	Attempts int
	Echoed   int
}

// Passed reports whether at least one attempt echoed.
func (r SizeProbeResult) Passed() bool { return r.Echoed > 0 }

// SafePayloadBounds describes payload sizes that avoid a detected drop
// window: sizes <= MaxBelowWindow and (when > 0) sizes >= MinAboveWindow
// echoed successfully.
type SafePayloadBounds struct {
	// DropWindow is the inclusive [lo, hi] range of sizes that consistently
	// failed while smaller and larger sizes passed. Zero when none found.
	DropWindowLo int
	DropWindowHi int
	// MaxBelowWindow is the largest passing size below the window (or the
	// largest passing size overall when there is no window).
	MaxBelowWindow int
	// MinAboveWindow is the smallest passing size above the window, or 0.
	MinAboveWindow int
}

// HasDropWindow reports whether a size-blackhole window was detected.
func (b SafePayloadBounds) HasDropWindow() bool { return b.DropWindowLo > 0 }

// SizeAllowed reports whether size avoids the detected drop window.
func (b SafePayloadBounds) SizeAllowed(size int) bool {
	if !b.HasDropWindow() {
		return true
	}
	return size < b.DropWindowLo || size > b.DropWindowHi
}

// ClampPayloadSize adjusts a desired payload size out of the drop window,
// preferring the largest safe size below it (padding/fragment bound), or
// the smallest safe size above it when nothing below fits.
func (b SafePayloadBounds) ClampPayloadSize(size int) int {
	if b.SizeAllowed(size) {
		return size
	}
	if b.MaxBelowWindow > 0 {
		return b.MaxBelowWindow
	}
	if b.MinAboveWindow > 0 {
		return b.MinAboveWindow
	}
	return size
}

// ProbeUDPSizes probes each size attempts times (default 2) with a fresh
// nonce per attempt. Sizes must be within [1, 65507].
func ProbeUDPSizes(ctx context.Context, probe UDPProbeFunc, sizes []int, attempts int) ([]SizeProbeResult, error) {
	if probe == nil {
		return nil, errors.New("exitnode: nil UDP probe func")
	}
	if attempts <= 0 {
		attempts = 2
	}
	seen := map[int]bool{}
	var uniq []int
	for _, size := range sizes {
		if size < 1 || size > 65507 {
			return nil, fmt.Errorf("exitnode: UDP probe size %d out of range", size)
		}
		if !seen[size] {
			seen[size] = true
			uniq = append(uniq, size)
		}
	}
	sort.Ints(uniq)
	results := make([]SizeProbeResult, 0, len(uniq))
	for _, size := range uniq {
		res := SizeProbeResult{Size: size, Attempts: attempts}
		for i := 0; i < attempts; i++ {
			if err := ctx.Err(); err != nil {
				return results, err
			}
			nonce := make([]byte, 16)
			if _, err := rand.Read(nonce); err != nil {
				return results, err
			}
			ok, err := probe(ctx, size, nonce)
			if err != nil {
				return results, err
			}
			if ok {
				res.Echoed++
			}
		}
		results = append(results, res)
	}
	return results, nil
}

// DetectDropWindow finds a contiguous run of failing sizes with passing
// sizes on both sides — the signature of a size-window blackhole, as
// opposed to a dead peer (everything fails) or an MTU ceiling (everything
// above a threshold fails).
func DetectDropWindow(results []SizeProbeResult) SafePayloadBounds {
	sorted := append([]SizeProbeResult(nil), results...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Size < sorted[j].Size })
	var bounds SafePayloadBounds
	for _, r := range sorted {
		if r.Passed() && r.Size > bounds.MaxBelowWindow {
			bounds.MaxBelowWindow = r.Size
		}
	}
	// Find the widest failing run flanked by passes.
	bestLo, bestHi, bestWidth := 0, 0, -1
	for i := 0; i < len(sorted); {
		if sorted[i].Passed() {
			i++
			continue
		}
		j := i
		for j+1 < len(sorted) && !sorted[j+1].Passed() {
			j++
		}
		flankedBelow := i > 0 && sorted[i-1].Passed()
		flankedAbove := j+1 < len(sorted) && sorted[j+1].Passed()
		if flankedBelow && flankedAbove && sorted[j].Size-sorted[i].Size > bestWidth {
			bestLo, bestHi, bestWidth = sorted[i].Size, sorted[j].Size, sorted[j].Size-sorted[i].Size
		}
		i = j + 1
	}
	if bestLo == 0 {
		return bounds
	}
	bounds.DropWindowLo, bounds.DropWindowHi = bestLo, bestHi
	bounds.MaxBelowWindow = 0
	for _, r := range sorted {
		if !r.Passed() {
			continue
		}
		if r.Size < bestLo && r.Size > bounds.MaxBelowWindow {
			bounds.MaxBelowWindow = r.Size
		}
		if r.Size > bestHi && (bounds.MinAboveWindow == 0 || r.Size < bounds.MinAboveWindow) {
			bounds.MinAboveWindow = r.Size
		}
	}
	return bounds
}

// LargestPassingSize binary-searches the largest size in [lo, hi] that
// echoes, assuming sizes pass up to a threshold and fail above it (MTU
// ceiling). It returns lo-1 when even lo fails.
func LargestPassingSize(ctx context.Context, probe UDPProbeFunc, lo, hi, attempts int) (int, error) {
	if lo < 1 || hi < lo || hi > 65507 {
		return 0, fmt.Errorf("exitnode: invalid size search range [%d, %d]", lo, hi)
	}
	passes := func(size int) (bool, error) {
		res, err := ProbeUDPSizes(ctx, probe, []int{size}, attempts)
		if err != nil {
			return false, err
		}
		return res[0].Passed(), nil
	}
	if ok, err := passes(lo); err != nil || !ok {
		return lo - 1, err
	}
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		ok, err := passes(mid)
		if err != nil {
			return lo, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo, nil
}

// UDPEchoProbe returns a UDPProbeFunc that sends a nonce-prefixed datagram
// of the requested size to addr and waits timeout for an echo containing
// the nonce from that same address.
func UDPEchoProbe(addr string, timeout time.Duration) UDPProbeFunc {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return func(ctx context.Context, size int, nonce []byte) (bool, error) {
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return false, err
		}
		conn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return false, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		payload := make([]byte, size)
		copy(payload, nonce)
		if _, err := conn.Write(payload); err != nil {
			return false, err
		}
		buf := make([]byte, 65535)
		deadline := time.Now().Add(timeout)
		for {
			_ = conn.SetReadDeadline(deadline)
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return false, nil
				}
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				return false, nil // ICMP refusal etc.: treat as no echo
			}
			if from.Port == raddr.Port && from.IP.Equal(raddr.IP) &&
				n >= len(nonce) && string(buf[:len(nonce)]) == string(nonce) {
				return true, nil
			}
		}
	}
}

// ParsePortList parses a candidate port list such as "443,8443,53" or a
// range "8000-8003" (mixable: "443,8000-8003"). Ports are deduplicated,
// order preserved, each within 1-65535, at most 64 candidates.
func ParsePortList(spec string) ([]int, error) {
	var ports []int
	seen := map[int]bool{}
	add := func(port int) error {
		if port < 1 || port > 65535 {
			return fmt.Errorf("exitnode: port %d out of range", port)
		}
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
		if len(ports) > 64 {
			return errors.New("exitnode: at most 64 candidate ports")
		}
		return nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hiN, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || hiN < loN {
				return nil, fmt.Errorf("exitnode: invalid port range %q", part)
			}
			for port := loN; port <= hiN; port++ {
				if err := add(port); err != nil {
					return nil, err
				}
			}
			continue
		}
		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("exitnode: invalid port %q", part)
		}
		if err := add(port); err != nil {
			return nil, err
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("exitnode: no candidate ports")
	}
	return ports, nil
}

// PortFailover tracks consecutive probe/heartbeat failures on the current
// candidate port and advances to the next candidate once the threshold is
// reached, wrapping around the list.
type PortFailover struct {
	Ports []int
	// Threshold is the consecutive-failure count that triggers failover
	// (default 3).
	Threshold int

	idx      int
	failures int
}

// NewPortFailover validates ports and returns a failover tracker starting
// at the first candidate.
func NewPortFailover(ports []int, threshold int) (*PortFailover, error) {
	if len(ports) == 0 {
		return nil, errors.New("exitnode: no candidate ports")
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("exitnode: port %d out of range", port)
		}
	}
	if threshold <= 0 {
		threshold = 3
	}
	return &PortFailover{Ports: append([]int(nil), ports...), Threshold: threshold}, nil
}

// Current returns the active candidate port.
func (f *PortFailover) Current() int { return f.Ports[f.idx] }

// Failures returns the consecutive-failure count on the current port.
func (f *PortFailover) Failures() int { return f.failures }

// RecordSuccess resets the consecutive-failure count.
func (f *PortFailover) RecordSuccess() { f.failures = 0 }

// RecordFailure counts one failed probe/heartbeat. It returns true when
// the threshold was reached and the active port advanced.
func (f *PortFailover) RecordFailure() bool {
	f.failures++
	if f.failures < f.Threshold || len(f.Ports) == 1 {
		if f.failures >= f.Threshold {
			f.failures = 0
		}
		return false
	}
	f.idx = (f.idx + 1) % len(f.Ports)
	f.failures = 0
	return true
}

// TryPorts runs attempt against each candidate port in failover order
// until one succeeds or every candidate has failed once. It returns the
// port that succeeded.
func (f *PortFailover) TryPorts(ctx context.Context, attempt func(ctx context.Context, port int) error) (int, error) {
	var errs []error
	for range f.Ports {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		port := f.Current()
		if err := attempt(ctx, port); err == nil {
			f.RecordSuccess()
			return port, nil
		} else {
			errs = append(errs, fmt.Errorf("port %d: %w", port, err))
		}
		// Force advancement to the next candidate for this sweep.
		f.failures = f.Threshold - 1
		f.RecordFailure()
	}
	return 0, errors.Join(errs...)
}

// UDPResilience is the explicit opt-in that wires the helpers above into
// the live exit-node UDP path (noiseConn.WriteTo, hence SOCKS ASSOCIATE).
// The zero value, and Enabled=false in any form, preserve existing
// behaviour exactly: no probing, no resizing, no port rewriting.
//
// When Enabled:
//   - Noise datagrams (junk this package generates itself) are resized out
//     of Bounds' drop window, or out of a window probed per destination
//     host when ProbeSizes is set and no static window is configured.
//     Probing assumes an echo peer (see UDPEchoProbe); against a peer that
//     never echoes it finds no window and changes nothing.
//   - Real payloads are resized the same way only when ClampPayload is
//     also set. Resizing truncates to MaxBelowWindow or zero-pads to
//     MinAboveWindow, which corrupts length-sensitive protocols
//     (WireGuard, QUIC); it is for peers known to tolerate it, and the
//     caller still sees the original length reported as written.
//   - CandidatePorts enables port failover for destinations whose
//     requested port is one of the candidates (the service is assumed to
//     listen on every candidate): the destination port is rewritten to
//     the failover tracker's current candidate, advancing after
//     FailoverThreshold consecutive WriteTo errors. With ProbePorts, the
//     first datagram to a host first sweeps the candidates with echo
//     probes (TryPorts) and starts on the first that answers. Replies
//     then arrive from the rewritten port, so this too is opt-in only.
//     Destinations on any other port (e.g. a gateway scan) are untouched.
type UDPResilience struct {
	Enabled bool
	// Bounds is a statically configured drop window; zero means none.
	Bounds SafePayloadBounds
	// ClampPayload also resizes real payloads, not only noise.
	ClampPayload bool
	// ProbeSizes, when set and Bounds has no window, are echo-probed once
	// per destination host before its first datagram.
	ProbeSizes    []int
	ProbeAttempts int           // default 2
	ProbeTimeout  time.Duration // per echo probe, default 2s
	// CandidatePorts is the failover candidate list (see ParsePortList).
	CandidatePorts    []int
	FailoverThreshold int // default 3
	ProbePorts        bool
}

// Validate reports a misconfigured opt-in. It is checked when the mask
// JSON carries a udpResilience object and again when a server starts with
// Enabled set; a disabled programmatic config is never consulted.
func (c UDPResilience) Validate() error {
	b := c.Bounds
	if b.HasDropWindow() {
		if b.DropWindowLo < 1 || b.DropWindowHi < b.DropWindowLo || b.DropWindowHi > 65507 {
			return fmt.Errorf("exitnode: invalid UDP drop window [%d, %d]", b.DropWindowLo, b.DropWindowHi)
		}
		if b.MaxBelowWindow < 0 || b.MaxBelowWindow >= b.DropWindowLo {
			return fmt.Errorf("exitnode: maxBelowWindow %d must be below the drop window", b.MaxBelowWindow)
		}
		if b.MinAboveWindow != 0 && (b.MinAboveWindow <= b.DropWindowHi || b.MinAboveWindow > 65507) {
			return fmt.Errorf("exitnode: minAboveWindow %d must be above the drop window", b.MinAboveWindow)
		}
		if b.MaxBelowWindow == 0 && b.MinAboveWindow == 0 {
			return errors.New("exitnode: drop window needs maxBelowWindow or minAboveWindow to clamp to")
		}
	}
	if len(c.ProbeSizes) > 64 {
		return errors.New("exitnode: at most 64 UDP probe sizes")
	}
	for _, size := range c.ProbeSizes {
		if size < 1 || size > 65507 {
			return fmt.Errorf("exitnode: UDP probe size %d out of range", size)
		}
	}
	if c.ProbeAttempts < 0 || c.ProbeAttempts > 10 {
		return errors.New("exitnode: probeAttempts must be 0-10")
	}
	if c.ProbeTimeout < 0 || c.ProbeTimeout > 30*time.Second {
		return errors.New("exitnode: probeTimeout must be 0-30s")
	}
	if len(c.CandidatePorts) > 0 {
		if _, err := NewPortFailover(c.CandidatePorts, c.FailoverThreshold); err != nil {
			return err
		}
		if len(c.CandidatePorts) > 64 {
			return errors.New("exitnode: at most 64 candidate ports")
		}
	}
	if c.FailoverThreshold < 0 || c.FailoverThreshold > 100 {
		return errors.New("exitnode: failoverThreshold must be 0-100")
	}
	if c.ProbePorts && len(c.CandidatePorts) == 0 {
		return errors.New("exitnode: probePorts needs candidatePorts")
	}
	if c.ClampPayload && !b.HasDropWindow() && len(c.ProbeSizes) == 0 {
		return errors.New("exitnode: clampPayload needs a dropWindow or probeSizes")
	}
	return nil
}

// resilienceState is the shared live state behind one server (or one
// Mask.WrapUDP conn): the failover tracker and per-host probed bounds.
type resilienceState struct {
	cfg      UDPResilience
	mu       sync.Mutex
	failover *PortFailover
	bounds   map[string]SafePayloadBounds
	probed   map[string]bool
	portSeen map[string]bool
	// probe builds the echo probe for one address; nil uses UDPEchoProbe.
	// Tests inject a fake so no real UDP socket is needed.
	probe func(addr string) UDPProbeFunc
}

// newResilienceState returns nil, nil when the opt-in is off, so callers
// can branch on a nil state and keep the original path untouched.
func newResilienceState(cfg UDPResilience) (*resilienceState, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &resilienceState{cfg: cfg, bounds: map[string]SafePayloadBounds{},
		probed: map[string]bool{}, portSeen: map[string]bool{}}
	if len(cfg.CandidatePorts) > 0 {
		failover, err := NewPortFailover(cfg.CandidatePorts, cfg.FailoverThreshold)
		if err != nil {
			return nil, err
		}
		s.failover = failover
	}
	return s, nil
}

func (s *resilienceState) probeFunc(addr string) UDPProbeFunc {
	if s.probe != nil {
		return s.probe(addr)
	}
	return UDPEchoProbe(addr, s.cfg.ProbeTimeout)
}

func (s *resilienceState) probeBudget() time.Duration {
	timeout := s.cfg.ProbeTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	attempts := s.cfg.ProbeAttempts
	if attempts <= 0 {
		attempts = 2
	}
	return timeout*time.Duration(attempts)*time.Duration(len(s.cfg.ProbeSizes)+len(s.cfg.CandidatePorts)) + timeout
}

func hostOf(addr net.Addr) string {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return udp.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func portOf(addr net.Addr) int {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return udp.Port
	}
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return n
}

func (s *resilienceState) isCandidate(port int) bool {
	for _, candidate := range s.cfg.CandidatePorts {
		if candidate == port {
			return true
		}
	}
	return false
}

// targetAddr rewrites a candidate-port destination to the current failover
// candidate, sweeping the candidates with echo probes first when
// ProbePorts is set. Any other destination is returned unchanged.
func (s *resilienceState) targetAddr(addr net.Addr) net.Addr {
	if s.failover == nil || !s.isCandidate(portOf(addr)) {
		return addr
	}
	host := hostOf(addr)
	// mu is held across the sweep: the failover tracker is shared by
	// every ASSOCIATE of the server, and probing is a once-per-host,
	// opt-in stall on the first datagram either way.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.ProbePorts && !s.portSeen[host] {
		s.portSeen[host] = true
		ctx, cancel := context.WithTimeout(context.Background(), s.probeBudget())
		// Advisory: if no candidate echoes, keep the current candidate
		// and let the real datagram (and WriteTo errors) decide.
		_, _ = s.failover.TryPorts(ctx, func(ctx context.Context, port int) error {
			target := net.JoinHostPort(host, strconv.Itoa(port))
			ok, err := s.probeFunc(target)(ctx, 64, []byte("ktest-udp-port-probe"))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("no echo")
			}
			return nil
		})
		cancel()
	}
	current := s.failover.Current()
	if udp, ok := addr.(*net.UDPAddr); ok {
		if udp.Port == current {
			return addr
		}
		rewritten := *udp
		rewritten.Port = current
		return &rewritten
	}
	return &net.UDPAddr{IP: net.ParseIP(host), Port: current}
}

// boundsFor returns the drop-window bounds for a destination: the static
// config, or a once-per-host echo probe (ProbeUDPSizes + DetectDropWindow)
// when ProbeSizes is set. A failed probe caches "no window" so a dead or
// non-echoing peer is not re-probed before every datagram.
func (s *resilienceState) boundsFor(addr net.Addr) SafePayloadBounds {
	if s.cfg.Bounds.HasDropWindow() || len(s.cfg.ProbeSizes) == 0 {
		return s.cfg.Bounds
	}
	host := hostOf(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.probed[host] {
		return s.bounds[host]
	}
	s.probed[host] = true
	ctx, cancel := context.WithTimeout(context.Background(), s.probeBudget())
	results, err := ProbeUDPSizes(ctx, s.probeFunc(addr.String()), s.cfg.ProbeSizes, s.cfg.ProbeAttempts)
	cancel()
	if err == nil {
		s.bounds[host] = DetectDropWindow(results)
	}
	return s.bounds[host]
}

// record feeds one real datagram's outcome into the failover tracker.
// Only candidate-port destinations count; a success resets the streak.
func (s *resilienceState) record(addr net.Addr, err error) {
	if s.failover == nil || !s.isCandidate(portOf(addr)) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.failover.RecordFailure()
	} else {
		s.failover.RecordSuccess()
	}
}

// resizeDatagram moves a datagram out of the drop window: truncated to
// MaxBelowWindow or zero-padded to MinAboveWindow, per ClampPayloadSize.
// Sizes already allowed (or no window) return the slice unchanged.
func resizeDatagram(p []byte, bounds SafePayloadBounds) []byte {
	size := bounds.ClampPayloadSize(len(p))
	switch {
	case size == len(p):
		return p
	case size < len(p):
		return p[:size]
	default:
		out := make([]byte, size)
		copy(out, p)
		return out
	}
}
