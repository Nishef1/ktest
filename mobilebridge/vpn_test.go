package mobilebridge

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

type fakePacketAdapter struct {
	starts    int
	stops     int
	failStart bool
	address   string
}

func (d *fakePacketAdapter) Start(_ int, address string) bool {
	d.address = address
	d.starts++
	return !d.failStart
}
func (d *fakePacketAdapter) Stop()              { d.stops++ }
func (d *fakePacketAdapter) IsRunning() bool    { return !d.failStart && d.starts > d.stops }
func (d *fakePacketAdapter) SupportsUDP() bool  { return true }
func (d *fakePacketAdapter) SupportsIPv6() bool { return true }

type fakeXrayTun struct {
	starts    int
	stops     int
	failStart bool
	running   bool
	lastError string
	address   string
}

func (x *fakeXrayTun) Start(_ int, address string) bool {
	x.address = address
	x.starts++
	if x.failStart {
		x.running = false
		if x.lastError == "" {
			x.lastError = "test Xray startup failure"
		}
		return false
	}
	x.running = true
	return true
}
func (x *fakeXrayTun) Stop() {
	x.stops++
	x.running = false
}
func (x *fakeXrayTun) IsRunning() bool   { return x.running }
func (*fakeXrayTun) SupportsUDP() bool   { return true }
func (*fakeXrayTun) SupportsIPv6() bool  { return true }
func (x *fakeXrayTun) LastError() string { return x.lastError }

type blockingStopAdapter struct {
	starts      atomic.Int32
	running     atomic.Bool
	stopStarted chan struct{}
	releaseStop chan struct{}
	stopOnce    sync.Once
	releaseOnce sync.Once
}

func newBlockingStopAdapter() *blockingStopAdapter {
	return &blockingStopAdapter{
		stopStarted: make(chan struct{}),
		releaseStop: make(chan struct{}),
	}
}
func (d *blockingStopAdapter) Start(int, string) bool {
	d.starts.Add(1)
	d.running.Store(true)
	return true
}
func (d *blockingStopAdapter) Stop() {
	d.running.Store(false)
	d.stopOnce.Do(func() { close(d.stopStarted) })
	<-d.releaseStop
}
func (d *blockingStopAdapter) IsRunning() bool { return d.running.Load() }
func (d *blockingStopAdapter) release() {
	d.releaseOnce.Do(func() { close(d.releaseStop) })
}
func (*blockingStopAdapter) SupportsUDP() bool  { return true }
func (*blockingStopAdapter) SupportsIPv6() bool { return true }

func resetVpnTestState() {
	StopVpnTun()
	SetAndroidVpnPacketAdapter(nil)
	SetAndroidXrayTunPaths("", "")
	vpnMu.Lock()
	coreSOCKSUDPReady = true
	coreIPv6VPNReady = true
	clear(vpnRecentFallbacks)
	vpnMu.Unlock()
}

func TestVpnPortRefusesWhenPacketGateIsClosed(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	vpnMu.Lock()
	coreSOCKSUDPReady = false
	vpnMu.Unlock()
	d := &fakePacketAdapter{}
	SetAndroidVpnPacketAdapter(d)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if report.Available || report.Active || !strings.Contains(report.Reason, "not validated") {
		t.Fatalf("closed gate advertised VPN readiness: %+v", report)
	}
	if err := AttachVpnTun(5); err == nil || d.starts != 0 {
		t.Fatalf("closed gate attached the packet adapter: %v starts=%d", err, d.starts)
	}
}

func TestServerlessPacketEndpointUsesOneNativeProfile(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := &proxySession{mode: "serverless", family: "both", socks: listener,
		localCores: &localCoreSet{upstreams: []smartproxy.Upstream{{Addr: "127.0.0.1:19000", LocalBypass: true}}}}
	addr, prefer, err := vpnPacketEndpoint(s)
	if err != nil || !prefer || addr != "127.0.0.1:19000" {
		t.Fatalf("native profile not selected: %s, %v, %v", addr, prefer, err)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		s.family = family
		addr, prefer, err := vpnPacketEndpoint(s)
		if err != nil || prefer || addr != listener.Addr().String() {
			t.Fatalf("family %s bypassed Go enforcement: %s, %v, %v", family, addr, prefer, err)
		}
	}
	s.family = "both"
	s.localCores.upstreams[0].Addr = "192.0.2.1:19000"
	if _, _, err := vpnPacketEndpoint(s); err == nil {
		t.Fatal("non-loopback Serverless endpoint accepted")
	}
	s.localCores.upstreams[0].Addr = "127.0.0.1:19000"
	s.split = true
	if _, _, err := vpnPacketEndpoint(s); err == nil {
		t.Fatal("direct native path accepted incompatible Go split policy")
	}
}

func TestServerlessAdapterRecoveryKeepsNativeEndpoint(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	const endpoint = "127.0.0.1:19000"
	// The fake adapter requires no live native binary. Install the same
	// immutable session metadata a successful Serverless launch publishes.
	proxyMu.Lock()
	activeProxy.mode = "serverless"
	activeProxy.family = "both"
	activeProxy.localCores = &localCoreSet{upstreams: []smartproxy.Upstream{{Addr: endpoint, LocalBypass: true}}}
	proxyMu.Unlock()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	if hev.starts != 1 || hev.address != endpoint || xray.starts != 0 {
		t.Fatalf("Serverless did not prefer a single native endpoint: HEV=%+v Xray=%+v", hev, xray)
	}
	hev.failStart = true
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || xray.starts != 1 || xray.address != endpoint || report.PacketAdapter != "Xray TUN (recovered)" ||
		report.PacketRoute != "Native Serverless SOCKS" || report.DomainInspection || report.RecoveryUsed != 1 {
		t.Fatalf("adapter recovery changed the profile endpoint: report=%+v Xray=%+v", report, xray)
	}
}

func TestVpnPrefersXrayTUNWhenHealthy(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "Xray TUN" || xray.starts != 1 || hev.starts != 0 ||
		report.PacketRoute != "Go SOCKS" || !report.DomainInspection || report.RecoveryLimit != maxVpnRecoveryAttempts {
		t.Fatalf("Xray was not selected as the primary packet engine: report=%+v xray=%+v hev=%+v", report, xray, hev)
	}
	StopVpnTun()
	if xray.stops != 1 || hev.stops != 0 {
		t.Fatalf("stopped inactive adapter: Xray=%d HEV=%d", xray.stops, hev.stops)
	}
}

func TestVpnFallsBackToHEVWhenXrayCannotStart(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{failStart: true, lastError: "unsupported test ABI"}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "HEV (automatic fallback)" ||
		report.FallbackReason != "unsupported test ABI" || hev.starts != 1 {
		t.Fatalf("HEV fallback was not automatic or observable: report=%+v xray=%+v hev=%+v", report, xray, hev)
	}
	StopVpnTun()
	if xray.stops != 1 || hev.stops != 1 {
		t.Fatalf("adapter cleanup repeated or missing: Xray=%d HEV=%d", xray.stops, hev.stops)
	}
}

func TestVpnRemembersCompatibleStartupFallbackOnlyForSameNetwork(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	previous := currentRouteNetworkToken()
	defer func() {
		routeNetworkMu.Lock()
		routeNetworkToken = previous
		routeNetworkMu.Unlock()
	}()
	if err := SetRouteNetworkToken("wifi:test-adapter"); err != nil {
		t.Fatal(err)
	}
	xray := &fakeXrayTun{failStart: true}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	proxyMu.Lock()
	activeProxy.split = true
	proxyMu.Unlock()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	StopVpnTun()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnStatus()), &report); err != nil {
		t.Fatal(err)
	}
	if xray.starts != 1 || hev.starts != 2 || report.PacketSelection != "Recent startup fallback" ||
		report.MTU != defaultTunPlan.MTU || report.DomainInspection || report.RecoveryUsed != 0 {
		t.Fatalf("recent compatible fallback not reused: %+v", report)
	}
	StopVpnTun()
	xray.failStart = false
	if err := SetRouteNetworkToken("cellular:test-adapter"); err != nil {
		t.Fatal(err)
	}
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	if xray.starts != 2 || hev.starts != 2 {
		t.Fatal("fallback escaped its network scope")
	}
	StopVpnTun()
	if err := SetRouteNetworkToken("wifi:test-adapter"); err != nil {
		t.Fatal(err)
	}
	vpnMu.Lock()
	for key := range vpnRecentFallbacks {
		vpnRecentFallbacks[key] = time.Now().Add(-time.Second)
	}
	vpnMu.Unlock()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	if xray.starts != 3 || hev.starts != 2 {
		t.Fatal("expired fallback prevented the default engine from being retried")
	}
}

func TestVpnAutomaticallyFallsBackWhenXrayExits(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	xray.running = false
	xray.lastError = "test process exited"
	if err := AttachVpnTun(6); err == nil || xray.stops != 0 || hev.starts != 0 {
		t.Fatalf("duplicate attach triggered recovery: err=%v Xray=%+v HEV=%+v", err, xray, hev)
	}
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnStatus()), &report); err != nil {
		t.Fatal(err)
	}
	if report.Active || hev.starts != 0 || xray.starts != 1 {
		t.Fatalf("read-only VPN status recovered a failed adapter: report=%+v xray=%+v hev=%+v", report, xray, hev)
	}
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "HEV (automatic fallback)" ||
		report.FallbackReason != "test process exited" || hev.starts != 1 {
		t.Fatalf("Xray exit did not trigger automatic HEV recovery: report=%+v xray=%+v hev=%+v", report, xray, hev)
	}
}

func TestVpnRecoversWithXrayWhenHEVFallbackStops(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}

	// The primary engine exits, so the next service health poll should switch
	// to HEV without requiring the user to disconnect.
	xray.running = false
	xray.lastError = "primary process exited"
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "HEV (automatic fallback)" {
		t.Fatalf("Xray failure did not fall back to HEV: %+v", report)
	}

	// If HEV later stops, try Xray again before failing the whole VPN.
	hev.failStart = true
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "Xray TUN (recovered)" ||
		!strings.Contains(report.FallbackReason, "recovered with Xray") {
		t.Fatalf("HEV failure did not recover with Xray: %+v", report)
	}
	if xray.starts != 2 {
		t.Fatalf("expected one Xray restart after HEV failure, got %d starts", xray.starts)
	}
}

func TestVpnRestartsXrayOnSameTunWhenHEVIsUnavailable(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{failStart: true}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	endpoint := xray.address
	xray.running = false
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || report.PacketAdapter != "Xray TUN (recovered)" ||
		xray.starts != 2 || xray.stops != 1 || hev.starts != 1 || hev.stops != 1 ||
		xray.address != endpoint || vpnTunFD != 5 || vpnRecoveryAttempts != 2 {
		t.Fatalf("same-TUN restart failed: report=%+v xray=%+v hev=%+v", report, xray, hev)
	}
	xray.running = false
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if report.Active || xray.starts != 2 || vpnRecoveryAttempts != maxVpnRecoveryAttempts {
		t.Fatalf("restarted after exhausting recovery budget: %+v", report)
	}
}

func TestVpnRecoveryBudgetFailsClosed(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	xray := &fakeXrayTun{}
	hev := &fakePacketAdapter{}
	xrayTun = xray
	SetAndroidVpnPacketAdapter(hev)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	vpnMu.Lock()
	vpnRecoveryAttempts = maxVpnRecoveryAttempts
	vpnMu.Unlock()
	xray.running = false
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnCapability()), &report); err != nil {
		t.Fatal(err)
	}
	if report.Active || report.PacketAdapter != "" ||
		!strings.Contains(report.FallbackReason, "recovery budget exhausted") {
		t.Fatalf("exhausted recovery budget did not fail closed: %+v", report)
	}
	if hev.starts != 0 {
		t.Fatalf("recovery continued after its retry budget was exhausted: HEV starts=%d", hev.starts)
	}
}

func TestVpnAttachesAdapterToLiveSOCKSAndStopsWithProxy(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	d := &fakePacketAdapter{}
	SetAndroidVpnPacketAdapter(d)
	if err := AttachVpnTun(5); err == nil {
		t.Fatal("VPN attached without a running proxy")
	}
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	var report vpnReport
	_ = json.Unmarshal([]byte(VpnCapability()), &report)
	if !report.Available {
		t.Fatalf("VPN unavailable with proxy and adapter: %+v", report)
	}
	if err := AttachVpnTun(5); err != nil || d.starts != 1 {
		t.Fatalf("attach failed: %v starts=%d", err, d.starts)
	}
	_ = json.Unmarshal([]byte(VpnCapability()), &report)
	if !report.Active || report.PacketAdapter != "HEV" {
		t.Fatalf("attached VPN not reported active: %+v", report)
	}
	StopProxy()
	if d.stops != 1 {
		t.Fatalf("proxy stop left the packet adapter running: stops=%d", d.stops)
	}
}

func TestStopVpnTunSerializesReattachmentUntilOldAdapterStops(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	adapter := newBlockingStopAdapter()
	SetAndroidVpnPacketAdapter(adapter)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	defer adapter.release()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() {
		StopVpnTun()
		close(stopped)
	}()
	select {
	case <-adapter.stopStarted:
	case <-time.After(time.Second):
		t.Fatal("adapter stop did not begin")
	}

	attached := make(chan error, 1)
	go func() { attached <- AttachVpnTun(6) }()
	select {
	case err := <-attached:
		t.Fatalf("reattached while the old adapter was still stopping: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	adapter.release()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("adapter stop did not finish after release")
	}
	select {
	case err := <-attached:
		if err != nil {
			t.Fatalf("reattach after serialized stop failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reattach remained blocked after the old adapter stopped")
	}
	if adapter.starts.Load() != 2 {
		t.Fatalf("expected exactly one fresh adapter start, got %d", adapter.starts.Load())
	}
}

func TestStopVpnTunIsIdempotentAfterTunnelIsClosed(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	adapter := &fakePacketAdapter{}
	SetAndroidVpnPacketAdapter(adapter)
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}

	StopVpnTun()
	if adapter.stops != 1 {
		t.Fatalf("first stop count = %d, want 1", adapter.stops)
	}
	StopVpnTun()
	if adapter.stops != 1 {
		t.Fatalf("repeated stop tore down an already stopped adapter: %d stops", adapter.stops)
	}
}

func TestVpnPortDoesNotOwnAndroidFileDescriptor(t *testing.T) {
	if err := AttachVpnTun(-1); err == nil {
		t.Fatal("accepted invalid Android TUN fd")
	}
}

func TestVpnTunPlanMatchesFullDualStackPolicy(t *testing.T) {
	var p vpnTunPlan
	if err := json.Unmarshal([]byte(VpnTunPlan()), &p); err != nil {
		t.Fatal(err)
	}
	if p.MTU < 1280 || p.IPv4Address == "" || p.IPv6Address == "" ||
		p.IPv4Route != "0.0.0.0" || p.IPv6Route != "::" ||
		p.IPv4DNS == "" || p.IPv6DNS == "" {
		t.Fatalf("incomplete Go-controlled Android TUN plan: %+v", p)
	}
}

func TestStaleCoreFailureDoesNotStopReplacementVPN(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	if _, err := StartProxy("balanced"); err != nil {
		t.Fatal(err)
	}
	defer StopProxy()
	proxyMu.Lock()
	old := activeProxy
	proxyMu.Unlock()
	StopProxy()
	adapter := &fakePacketAdapter{}
	SetAndroidVpnPacketAdapter(adapter)
	if _, err := StartProxy("fast"); err != nil {
		t.Fatal(err)
	}
	if err := AttachVpnTun(5); err != nil {
		t.Fatal(err)
	}
	stopFailedProxySession(old, "late old core failure")
	var report vpnReport
	if err := json.Unmarshal([]byte(VpnStatus()), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Active || adapter.stops != 0 || !ProxyRunning() {
		t.Fatalf("stale failure stopped replacement VPN: %+v adapter=%+v", report, adapter)
	}
	proxyMu.Lock()
	current := activeProxy
	proxyMu.Unlock()
	stopFailedProxySession(current, "current core failed")
	if ProxyRunning() || adapter.stops != 1 {
		t.Fatalf("current failure did not stop its packet path: %+v", adapter)
	}
}

func TestStopProxyStopsActivePacketAdapterFirst(t *testing.T) {
	resetVpnTestState()
	defer resetVpnTestState()
	backend := &fakePacketAdapter{starts: 1}
	SetAndroidVpnPacketAdapter(backend)
	vpnMu.Lock()
	activePacketAdapter = backend
	activeAdapterName = "HEV"
	vpnActive = true
	vpnTunFD = 5
	vpnSOCKSEndpoint = "127.0.0.1:1080"
	vpnMu.Unlock()
	StopProxy()
	if backend.stops != 1 {
		t.Fatalf("disconnect did not stop the attached TUN dataplane: %d", backend.stops)
	}
}
