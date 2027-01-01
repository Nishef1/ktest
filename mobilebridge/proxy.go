package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/cdnranges"
	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionpolicy"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/corelog"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/front"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

// The local Go proxy carries TCP, encrypted packet DNS and foreign-exit UDP.
// This is not a system VPN and starting listeners is not proof of Internet access.
type proxySession struct {
	generation   uint64
	split        bool
	family       string
	mode         string
	upstream     string
	exitLocation string
	socks        net.Listener
	httpAddress  string
	tunSocks     string
	lanAddress   string
	lanError     string
	stopLAN      func()
	ctx          context.Context
	cancel       context.CancelFunc
	core         *connectionsession.Session
	closeDNS     func()
	dnsOverride  string
	dnsPolicy    string
	diagnostics  *proxyDiagnostics
	native       *nativeCore
	carrier      *fastCarrier
	localCores   *localCoreSet
	xrayError    string
	fronter      *front.Fronter
	frontDir     string
	automatic    *automaticExit
}

type proxyDiagnostics struct {
	mu              sync.Mutex
	dnsFailures     int
	dnsError        string
	tcpAttempts     int
	tcpFailures     int
	tcpBlocked      int
	tlsResponses    int
	udpAssociations int
	udpFailures     int
	udp443Failures  int
	lastPath        string // method label only; no destination, credentials, or payloads
	lastRouteMS     int64
	lastConnectMS   int64
	lastFailure     string
}

type proxyReport struct {
	Generation          uint64 `json:"generation"`
	DestinationFamily   string `json:"destination_family,omitempty"`
	Running             bool   `json:"running"`
	Mode                string `json:"mode,omitempty"`
	Socks               string `json:"socks,omitempty"`
	HTTP                string `json:"http,omitempty"`
	LAN                 string `json:"lan,omitempty"`
	LANError            string `json:"lan_error,omitempty"`
	Coverage            string `json:"coverage"`
	Detail              string `json:"detail"`
	Upstream            string `json:"upstream,omitempty"`
	ExitLocation        string `json:"exit_location,omitempty"`
	AIExit              bool   `json:"ai_exit"`
	Phase               string `json:"phase"`
	Error               string `json:"error,omitempty"`
	DNSFailures         int    `json:"dns_failures"`
	DNSError            string `json:"dns_error,omitempty"`
	DNSOverride         string `json:"dns_override,omitempty"`
	DNSPolicy           string `json:"dns_policy,omitempty"`
	TCPAttempts         int    `json:"tcp_attempts"`
	TCPFailures         int    `json:"tcp_failures"`
	TCPBlocked          int    `json:"tcp_blocked"`
	TLSResponses        int    `json:"tls_responses"`
	UDPAssociations     int    `json:"udp_associations"`
	UDPFailures         int    `json:"udp_failures"`
	UDP443Failures      int    `json:"udp_443_failures"`
	LastRoute           string `json:"last_route,omitempty"`
	LastRouteMS         int64  `json:"last_route_ms"`
	LastConnectMS       int64  `json:"last_connect_ms"`
	Native              bool   `json:"native"`
	Method              string `json:"method,omitempty"`
	TLSSummary          string `json:"tls_summary,omitempty"`
	Fronting            bool   `json:"fronting"`
	FrontAccepted       int    `json:"front_accepted,omitempty"`
	FrontRefused        int    `json:"front_refused,omitempty"`
	FrontDisabled       string `json:"front_disabled,omitempty"`
	FrontEdgeIP         string `json:"front_edge_ip,omitempty"`
	FrontEdgeFamily     string `json:"front_edge_family,omitempty"`
	FrontEdgeStatus     int    `json:"front_edge_status,omitempty"`
	FrontEdgeAt         int64  `json:"front_edge_at,omitempty"`
	NativeCDNCandidates int    `json:"native_cdn_candidates,omitempty"`
	XrayReady           bool   `json:"xray_ready"`
	XrayError           string `json:"xray_error,omitempty"`
	Filtering           string `json:"filtering,omitempty"`
	LastFailure         string `json:"last_failure,omitempty"`

	smartproxy.QUICCounts
	smartproxy.IPFamilyCounts
}

type proxyStartup struct {
	mode   string
	phase  string
	detail string
	cancel context.CancelFunc
}

var proxyMu sync.Mutex
var proxyStartMu sync.Mutex
var proxyGeneration uint64
var activeProxy *proxySession
var pendingProxy *proxyStartup
var proxyFailure string

func setNativeStartupDetail(mode, detail string) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if pendingProxy != nil && pendingProxy.mode == mode {
		pendingProxy.detail = detail
	}
}

func currentReportLocked() proxyReport {
	if activeProxy == nil {
		report := proxyReport{Running: false, Phase: "stopped", Coverage: "proxy", Detail: "Stopped", Error: proxyFailure}
		if pendingProxy != nil {
			report.Phase, report.Mode, report.Detail = pendingProxy.phase, pendingProxy.mode, "Preparing connection"
			if pendingProxy.detail != "" {
				report.Detail = pendingProxy.detail
			}
		}
		if proxyFailure != "" {
			report.Phase, report.Detail = "failed", proxyFailure
		}
		return report
	}
	report := proxyReport{
		Generation:        activeProxy.generation,
		Running:           true,
		Mode:              activeProxy.mode,
		DestinationFamily: activeProxy.family,
		Phase:             "listening",
		Socks:             activeProxy.socks.Addr().String(),
		HTTP:              activeProxy.httpAddress,
		LAN:               activeProxy.lanAddress,
		LANError:          activeProxy.lanError,
		Coverage:          "proxy",
		Upstream:          activeProxy.upstream,
		ExitLocation:      activeProxy.exitLocation,
		DNSOverride:       activeProxy.dnsOverride,
		DNSPolicy:         activeProxy.dnsPolicy,
		Detail:            "Local proxy listeners are active. Configure a proxy-capable app; VPN is not enabled.",
	}
	if activeProxy.mode == "sni-spoof" {
		report.Detail = "Standalone SNI helper uses the original ISP IP; no foreign exit is active. TCP only."
	}
	activeProxy.diagnostics.mu.Lock()
	report.DNSFailures, report.DNSError = activeProxy.diagnostics.dnsFailures, activeProxy.diagnostics.dnsError
	report.TCPAttempts, report.TCPFailures, report.TLSResponses = activeProxy.diagnostics.tcpAttempts, activeProxy.diagnostics.tcpFailures, activeProxy.diagnostics.tlsResponses
	report.TCPBlocked = activeProxy.diagnostics.tcpBlocked
	report.UDPAssociations, report.UDPFailures, report.UDP443Failures = activeProxy.diagnostics.udpAssociations, activeProxy.diagnostics.udpFailures, activeProxy.diagnostics.udp443Failures
	report.LastRoute, report.LastRouteMS, report.LastConnectMS = activeProxy.diagnostics.lastPath, activeProxy.diagnostics.lastRouteMS, activeProxy.diagnostics.lastConnectMS
	report.LastFailure = activeProxy.diagnostics.lastFailure
	activeProxy.diagnostics.mu.Unlock()
	if activeProxy.core != nil && activeProxy.core.Proxy != nil {
		report.Filtering = activeProxy.core.Proxy.FilteringSummary()
		report.AIExit = activeProxy.core.Proxy.HasVerifiedExit()
		report.QUICCounts = activeProxy.core.Proxy.QUICSummary()
		report.IPFamilyCounts = activeProxy.core.Proxy.FamilySummary()
	}
	if activeProxy.native != nil {
		report.Native, report.Method = true, activeProxy.native.method
		report.TLSSummary = activeProxy.native.tlsSummary
		report.NativeCDNCandidates = activeProxy.native.cdnCandidates
	}
	if activeProxy.automatic != nil {
		if address, method, location, tlsSummary, candidates := activeProxy.automatic.snapshotWithCandidates(); address != "" {
			report.Upstream, report.Method, report.ExitLocation, report.Native = address, method, location, true
			report.TLSSummary = tlsSummary
			report.NativeCDNCandidates = candidates
		}
	}
	report.XrayError = activeProxy.xrayError
	if activeProxy.localCores != nil {
		for _, c := range activeProxy.localCores.cores {
			if activeProxy.mode == "sni-spoof" {
				report.Native, report.Method = true, c.method
				report.TLSSummary = c.tlsSummary
				select {
				case <-c.done:
					report.XrayError = "Standalone Xray exited; local proxy is no longer usable"
					if c.err != nil {
						report.XrayError = c.err.Error()
					}
				default:
					report.XrayReady = true
				}
				continue
			}
			if c.method != "Xray TLS fragment" {
				continue
			}
			select {
			case <-c.done:
				report.XrayError = "Xray local core exited; other strategies remain available"
			default:
				report.XrayReady = true
			}
		}
	}
	if activeProxy.fronter != nil {
		report.Fronting = true
		report.FrontAccepted, report.FrontRefused = activeProxy.fronter.Stats()
		report.FrontDisabled = activeProxy.fronter.Disabled()
		ip, family, status, at := activeProxy.fronter.LastVerifiedEdge()
		if ip != "" {
			report.FrontEdgeIP, report.FrontEdgeFamily, report.FrontEdgeStatus = ip, family, status
			report.FrontEdgeAt = at.Unix()
		}
	}
	return report
}

func encodeReport(v proxyReport) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{\"running\":false,\"coverage\":\"proxy\",\"detail\":\"Status unavailable\"}"
	}
	return string(b)
}

// ProxyRunning reports the published session state without collecting diagnostics
// or serializing JSON. Like ProxyStatus, it is not an internet reachability check.
func ProxyRunning() bool {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return activeProxy != nil
}

var earlierDown, earlierUp int64

func sessionTraffic(s *proxySession) (down, up int64) {
	if s == nil || s.core == nil || s.core.Proxy == nil {
		return 0, 0
	}
	return s.core.Proxy.Traffic()
}

func proxyTraffic() (down, up int64) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	down, up = sessionTraffic(activeProxy)
	return earlierDown + down, earlierUp + up
}

func ResetProxyTraffic() {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	earlierDown, earlierUp = 0, 0
}

func ProxyDownloadedBytes() int64 {
	down, _ := proxyTraffic()
	return down
}

func ProxyUploadedBytes() int64 {
	_, up := proxyTraffic()
	return up
}

// ProxyStatus can be polled by Android without changing the network.
func ProxyStatus() string {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return encodeReport(currentReportLocked())
}

// StartAndroidProxyWithUpstream keeps stable local ports even when an Android
// user supplies an explicit SOCKS upstream instead of the packaged core.
func StartAndroidProxyWithUpstream(mode, upstream, privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) {
		return "", errors.New("Android proxy requires an app-private directory")
	}
	return startProxyConfigured(mode, upstream, nil, "", "", privateDir)
}

func launchSessionCore(ctx context.Context, mode string, native *nativeOptions) (managed *nativeCore, verified *observedExit, carrier *fastCarrier, err error) {
	defer func() {
		if err != nil && carrier != nil {
			carrier.stop()
			carrier = nil
		}
	}()
	if mode == "mozilla" && !native.direct {
		if carrier, err = startMozillaChain(ctx, *native); err != nil {
			return
		}
		if carrier != nil {
			native.carrier, native.viaFast = carrier.address, false
		}
	}
	if native.viaFast && mode == "aether" && native.profile == nil && (!currentAetherTLS().AutomaticShaping() || !aetherFastEligible(native.method, currentAetherTLS().Fragment) || currentAetherTLS().Transport.Routes.H2Upstream != "") {
		native.viaFast = false
	}
	if native.viaFast && mode == "aether" && native.profile == nil {
		var carrierErr error
		attempted := false
		var carrierMu sync.Mutex
		native.ensureCarrier = func(ctx context.Context) (string, error) {
			carrierMu.Lock()
			defer carrierMu.Unlock()
			if !attempted {
				attempted = true
				carrier, carrierErr = startFastCarrier(ctx, native.libraryDir, native.privateDir)
			}
			if carrierErr != nil {
				return "", carrierErr
			}
			return carrier.address, nil
		}
	} else if native.viaFast {
		if mode != "aether" && mode != "mozilla" && mode != "tor" && mode != "psiphon" {
			err = errors.New("only Aether, Mozilla, Psiphon and Tor can run through Fast")
			return
		}
		started, carrierErr := startFastCarrier(ctx, native.libraryDir, native.privateDir)
		if carrierErr != nil {
			native.carrier, native.viaFast = "", false
		} else {
			carrier, native.carrier = started, started.address
		}
	}
	switch {
	case mode == "lantern":
		managed, err = launchLanternManaged(ctx, *native)
	case mode == "server":
		managed, err = launchServerManaged(ctx, *native)
	case mode == "mozilla":
		managed, err = launchMozillaManaged(ctx, *native)
	case mode == "aether" && native.profile == nil:
		var checked observedExit
		if managed, checked, err = launchVerifiedNativeProfiles(ctx, *native); err == nil {
			verified = &checked
		}
	case mode == "psiphon" && native.profile == nil:
		var checked observedExit
		if managed, checked, err = launchPsiphonTorLadder(ctx, mode, *native); err == nil {
			verified = &checked
		}
	default:
		managed, err = launchNative(ctx, mode, *native)
	}
	if err == nil && carrier != nil && !managed.usesExternalCarrier {
		carrier.stop()
		carrier = nil
	}
	return
}

func startProxy(mode, upstream string, native *nativeOptions, localDir string) (report string, startErr error) {
	return startProxyWithFronting(mode, upstream, native, localDir, "")
}

func startProxyWithFronting(mode, upstream string, native *nativeOptions, localDir, frontDir string) (report string, startErr error) {
	return startProxyWithNativeCores(mode, upstream, native, localDir, frontDir, "")
}

// localStateDir is explicitly the Android filesDir, not the APK native
// directory. Xray writes only temporary non-secret config there.
func startProxyWithNativeCores(mode, upstream string, native *nativeOptions, localDir, frontDir, localStateDir string) (report string, startErr error) {
	return startProxyConfigured(mode, upstream, native, localDir, frontDir, localStateDir)
}

func startProxyConfigured(mode, upstream string, native *nativeOptions, localDir, frontDir, localStateDir string) (report string, startErr error) {
	family := currentDestinationFamily()
	if family != "both" && frontDir != "" {
		return "", errors.New("single-family destination policy cannot use TLS fronting")
	}
	spoofDomain := ""
	if mode == "sni-spoof" {
		if native != nil || localDir == "" || localStateDir == "" || frontDir != "" {
			return "", errors.New("SNI Spoof requires a standalone app-private Xray session")
		}
		spoofDomain, upstream = upstream, ""
	}
	if mode == "serverless" {
		return "", errors.New("Serverless has been retired on Android; select a different mode")
	}
	if mode == "fast" && upstream != "" {
		return "", errors.New("Fast only permits managed Aether exits; use Balanced for an external SOCKS core")
	}
	// Long upstream validation must never hold proxyMu: Android status polling
	// calls ProxyStatus on the UI thread. Serialize only start calls here.
	proxyStartMu.Lock()
	defer proxyStartMu.Unlock()
	var split *smartproxy.SplitPolicy
	if localStateDir != "" || native != nil {
		var err error
		split, err = smartproxy.NewSplitPolicyWithBlock(pendingSplitDomains, pendingSplitCIDRs, pendingSplitLAN, pendingBlockedDomains, pendingBlockedCIDRs)
		if err != nil {
			return "", err
		}
	}
	if nativeComparisonActive.Load() {
		return "", errors.New("finish or cancel the Aether comparison before connecting")
	}
	if manualIdentityActive.Load() {
		return "", errors.New("finish Aether identity management before connecting")
	}
	if cdnScanRunning() {
		return "", errors.New("stop the CDN scan before testing or connecting")
	}
	proxyMu.Lock()
	if activeProxy != nil {
		proxyMu.Unlock()
		return "", errors.New("proxy already running; disconnect before switching modes")
	}
	proxyGeneration++
	generation := proxyGeneration
	budget := 25 * time.Second
	if native != nil {
		budget = nativeStartupBudget(mode, native)
	}
	startContext, startCancel := context.WithTimeout(context.Background(), budget)
	startup := &proxyStartup{mode: mode, phase: "preparing", cancel: startCancel}
	pendingProxy, proxyFailure = startup, ""
	proxyMu.Unlock()
	resetAutoConnectStatus()
	defer func() {
		startCancel()
		proxyMu.Lock()
		defer proxyMu.Unlock()
		if pendingProxy == startup {
			pendingProxy = nil
			if startErr != nil {
				proxyFailure = startErr.Error()
			}
		}
	}()
	if localStateDir != "" && realPrivateDirectory(localStateDir) {
		cdnranges.Load(localStateDir)
	}
	// Keep cached/manual CDN observations, but do not scan proactively on
	// every cold network. The actual requested connection drives discovery.
	switch mode {
	case "balanced", "fast", "aether", "sni-spoof":
	case "psiphon", "tor", "lantern", "mozilla", "server":
		if native == nil {
			return "", errors.New("this mode requires its managed native backend")
		}
	default:
		return "", fmt.Errorf("mode %q is not available in this Android build", mode)
	}
	var managed *nativeCore
	var verifiedNative *observedExit
	var carrier *fastCarrier
	keepCarrier := false
	keepManaged := false
	if native != nil {
		proxyMu.Lock()
		startup.phase = "starting_core"
		proxyMu.Unlock()
		var err error
		managed, verifiedNative, carrier, err = launchSessionCore(startContext, mode, native)
		if err != nil {
			return "", err
		}
		defer func() {
			if !keepCarrier && carrier != nil {
				carrier.stop()
			}
		}()
		cancelNative := context.AfterFunc(startContext, managed.cancel)
		defer func() {
			cancelNative()
			if !keepManaged {
				managed.stop()
			}
		}()
		upstream = managed.address
	}
	if mode != "balanced" && mode != "fast" && mode != "sni-spoof" && upstream == "" {
		return "", errors.New("a local SOCKS5 upstream is required for this mode")
	}
	var upstreams []smartproxy.Upstream
	if mode == "balanced" || mode == "fast" {
		upstreams = append(smartproxy.PlainUpstreams(), smartproxy.DesyncUpstreams()...)
	}
	var err error
	var localCores *localCoreSet
	var xrayError string
	keepLocal := false
	if localDir != "" {
		if mode == "sni-spoof" {
			localCores, err = launchAndroidSNISpoof(startContext, localDir, localStateDir, spoofDomain)
		} else if localStateDir != "" && androidXrayEnabled(mode) {
			// Independent local processes can start in parallel. Keep their sets
			// separate until both workers finish; no shared slice mutations.
			xray := &localCoreSet{}
			xrayCtx, cancelXray := context.WithCancel(startContext)
			xrayDone := make(chan error, 1)
			go func() {
				xrayDone <- attachAndroidXray(xrayCtx, xray, localDir, localStateDir)
			}()
			localCores, err = launchAndroidLocalCores(startContext, localDir)
			if err != nil {
				cancelXray()
			}
			xerr := <-xrayDone
			cancelXray()
			if err != nil {
				xray.stop()
				return "", err
			}
			if xerr != nil {
				xrayError = xerr.Error()
				xray.stop()
			} else {
				localCores.cores = append(localCores.cores, xray.cores...)
				localCores.upstreams = append(localCores.upstreams, xray.upstreams...)
			}
		} else {
			localCores, err = launchAndroidLocalCores(startContext, localDir)
		}
		if err != nil {
			return "", err
		}
		defer func() {
			if !keepLocal {
				localCores.stop()
			}
		}()
		upstreams = append(upstreams, localCores.upstreams...)
	}
	location := ""
	if upstream != "" {
		proxyMu.Lock()
		if pendingProxy == startup {
			startup.phase = "verifying_upstream"
		}
		proxyMu.Unlock()
		var checked observedExit
		var err error
		if verifiedNative != nil {
			checked = *verifiedNative
		} else if managed != nil {
			checked, err = waitNative(startContext, mode, managed)
		} else {
			checked, err = verifyLocalUpstream(startContext, upstream)
		}
		if err != nil {
			return "", fmt.Errorf("upstream not verified: %w", err)
		}
		location = checked.Region
		upstream = checked.Address
		upstreams = append(upstreams, smartproxy.Upstream{
			Name: "Verified " + mode + " SOCKS5", Addr: upstream,
			Exit: true, AIEligible: foreignRegion(checked), Late: mode == "balanced" || mode == "fast",
			IPv6Exit: mode == "aether" && managed != nil && managed.warpExit,
			Rank:     9,
		})
	}
	settings := currentCoreSettings()
	config := smartproxy.Config{Upstreams: upstreams, RecoverIPHostSNI: localDir != "" && settings.Sniffing, DestinationFamily: family, PreferIPv6: true, VerifyAddress: smartproxy.VerifyAddress}
	var automatic *automaticExit
	keepAutomatic := false
	if mode == "balanced" || mode == "fast" {
		config.HistoryFile, config.HistoryKey = mobileHistory(mode, localStateDir)
		config.KnownEdges = loadVerifiedCDNEdges(localStateDir, "cloudflare")
		config.DirectQUIC = upstream == ""
		if localDir != "" && localStateDir != "" && upstream == "" && (mode != "fast" || !fastExitOff.Load() || fastTorOn.Load()) {
			automatic = newAutomaticExit(mode, localDir, localStateDir, config.HistoryKey)
			defer func() {
				if !keepAutomatic {
					automatic.stop()
				}
			}()
			config.DirectQUIC = mode == "fast"
			config.EnsureExit = automatic.ensure
			config.VerifyExit = func(ctx context.Context, u smartproxy.Upstream) error {
				if family != "both" {
					_, _, err := egresscheck.ProbeForeignExitFamily(ctx, u.Addr, family)
					return err
				}
				_, err := verifyLocalUpstream(ctx, u.Addr)
				return err
			}
			config.VerifyCarrier = func(ctx context.Context, u smartproxy.Upstream) error {
				if family != "both" {
					_, _, err := egresscheck.ProbeExitLocationFamily(ctx, u.Addr, family)
					return err
				}
				_, err := verifyLocalCarrier(ctx, u.Addr)
				return err
			}
		}
	}
	diagnostics := &proxyDiagnostics{}
	if corelog.Enabled("debug") {
		config.LogLine = func(line string) { corelog.Add("debug", "route", line) }
	}
	config.OnEvent = func(e smartproxy.Event) {
		logCoreEvent(e)
		diagnostics.mu.Lock()
		defer diagnostics.mu.Unlock()
		if e.Port == "53" && e.Err != "" {
			diagnostics.dnsFailures++
			diagnostics.dnsError = "DNS exchange failed"
		}
		if e.UDP {
			if e.OK {
				diagnostics.udpAssociations++
			} else if e.Err != "" {
				diagnostics.udpFailures++
				if e.Port == "443" {
					diagnostics.udp443Failures++
				}
			}
			return
		}
		if e.Port != "53" {
			diagnostics.tcpAttempts++
			switch {
			case e.Blocked:
				diagnostics.tcpBlocked++
			case e.Err != "":
				diagnostics.tcpFailures++
			}
			if e.Failure != "" {
				diagnostics.lastFailure = e.Failure
			}
			if e.TLSResponse {
				diagnostics.tlsResponses++
			}
			if e.OK && e.Path != "" {
				diagnostics.lastPath = e.Path
				diagnostics.lastRouteMS = e.Took.Milliseconds()
				diagnostics.lastConnectMS = e.ConnectMS
			}
		}
	}
	connectionpolicy.Configure(mode, &config)
	savedDNS := currentDNSOverride()
	dnsSOCKS, customDNS := upstream, savedDNS
	dnsPolicy := "automatic"
	switch {
	case connectiondns.IsDoH(customDNS) && dnsSOCKS != "":
		dnsPolicy = "manual encrypted DNS through exit"
	case connectiondns.IsDoH(customDNS):
		dnsPolicy = "manual encrypted DNS"
	case customDNS != "" && dnsSOCKS != "":
		dnsPolicy = "manual TCP through exit; encrypted fallback through exit"
	case customDNS != "":
		dnsPolicy = "manual direct UDP/TCP; encrypted fallback"
	case dnsSOCKS != "":
		dnsPolicy = "encrypted DNS through exit"
	}
	closeDNS := func() {}
	config.Split = split
	config.Resolve, config.Resolve6, err = connectiondns.MobileResolversPolicy(mode, dnsSOCKS, customDNS, family != "both")
	if err != nil {
		return "", err
	}
	config.ExchangeDNS, closeDNS, err = connectiondns.MobilePacketDNSWithCustom(mode, dnsSOCKS, customDNS)
	if err != nil {
		return "", err
	}
	keepDNS := false
	defer func() {
		if !keepDNS {
			closeDNS()
		}
	}()
	closeDirect, err := applyCoreDNS(&config, settings)
	if err != nil {
		return "", err
	}
	closeRemote := closeDNS
	closeDNS = func() { closeDirect(); closeRemote() }
	var fronter *front.Fronter
	if frontDir != "" {
		if mode != "balanced" && mode != "fast" {
			return "", errors.New("local CA fronting is only offered for Balanced and Fast")
		}
		ca, err := loadAndroidFrontCA(frontDir)
		if err != nil {
			return "", fmt.Errorf("Android CA cannot enable fronting: %w", err)
		}
		// The same desktop domain-family matcher, hedged front scoring,
		// TLS upstream verification and reject-after-app-CA-failure are reused.
		// A public HTTPS status is not proof of reachability for other services.
		preferred := map[string][]string{}
		if localStateDir != "" {
			for _, provider := range []string{"cloudflare", "google", "fastly", "meta"} {
				preferred[provider] = loadVerifiedCDNEdges(localStateDir, provider)
			}
		}
		fronter = front.New(front.Config{CA: ca, Families: front.DefaultFamilies(), Resolve: config.Resolve, PreferredEdges: preferred})
		upstreamFor := func() smartproxy.Upstream {
			u := fronter.Upstream()
			if match := u.Match; wholeDevice.Load() {
				u.Match = func(host string) bool { return !front.HasOwnApp(host) && match(host) }
			}
			return u
		}
		if localStateDir != "" {
			targets, targetErr := loadRouteTargets(localStateDir)
			if targetErr != nil {
				return "", targetErr
			}
			u := upstreamFor()
			originalMatch := u.Match
			u.Match = func(host string) bool {
				return routeFrontingAllowed(targets, host) && (originalMatch == nil || originalMatch(host))
			}
			config.Upstreams = append(config.Upstreams, u)
		} else {
			config.Upstreams = append(config.Upstreams, upstreamFor())
		}
	}
	if upstream != "" {
		config.VerifyExit = func(ctx context.Context, _ smartproxy.Upstream) error {
			if family != "both" {
				if _, _, err := egresscheck.ProbeForeignExitFamily(ctx, upstream, family); err != nil {
					return err
				}
			}
			checked, err := verifyLocalUpstream(ctx, upstream)
			if err == nil && mode == "tor" {
				err = egresscheck.ProbeTorExit(ctx, checked.Address)
			}
			return err
		}
		config.VerifyCarrier = func(ctx context.Context, _ smartproxy.Upstream) error {
			if family != "both" {
				_, _, err := egresscheck.ProbeExitLocationFamily(ctx, upstream, family)
				return err
			}
			_, err := verifyModeUpstream(ctx, mode, upstream)
			return err
		}
	}
	proxy, err := smartproxy.New(config)
	if err != nil {
		return "", err
	}
	if automatic != nil {
		automatic.proxy = proxy
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if activeProxy != nil || proxyGeneration != generation {
		return "", errors.New("proxy start canceled or another session became active")
	}
	if err := startContext.Err(); err != nil {
		return "", err
	}
	if managed != nil {
		select {
		case <-managed.done:
			return "", errors.New("native core exited during connection startup")
		default:
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	androidSession := localStateDir != "" || (native != nil && native.privateDir != "")
	core, listeners, err := startListeners(ctx, proxy, androidSession, settings)
	if err != nil {
		cancel()
		return "", err
	}
	// The session owns the listeners; Android only consumes their addresses.
	session := &proxySession{generation: generation, split: split != nil, family: family, mode: mode, upstream: upstream, exitLocation: location, socks: core.SOCKS, httpAddress: listeners.http, tunSocks: listeners.tun, lanAddress: listeners.lan, lanError: listeners.lanError, stopLAN: listeners.stopLAN, ctx: ctx, cancel: cancel, core: core, closeDNS: closeDNS, dnsOverride: savedDNS, dnsPolicy: dnsPolicy, diagnostics: diagnostics, native: managed, carrier: carrier, localCores: localCores, fronter: fronter, xrayError: xrayError, automatic: automatic}
	activeProxy = session
	session.frontDir = frontDir
	// Android uses packaged/cached CDN ranges and starts foreign exits only
	// on actual protected traffic. Explicit range refresh remains available.
	keepDNS = true
	keepManaged = true
	keepLocal = true
	keepCarrier = true
	keepAutomatic = true
	if mode == "fast" && automatic != nil {
		go func() { _ = automatic.ensure(ctx) }()
	}
	if localCores != nil {
		for _, child := range localCores.cores {
			go func() {
				select {
				case <-ctx.Done():
				case <-child.done:
					if mode == "sni-spoof" {
						// It is our only active method: a dead Xray cannot leave
						// a misleading "connected" listener or a stale VPN.
						failure := "Standalone Xray exited; reconnect to retry the selected profile"
						if child.err != nil {
							failure = child.err.Error()
						}
						stopFailedProxySession(session, failure)
						return
					}
					// Balanced/Fast still race the remaining methods.
					removeCorePaths(proxy, localCores.upstreams, child.address)
				}
			}()
		}
	}
	if managed != nil {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-managed.done:
			}
			stopFailedProxySession(session, "Native core stopped; reconnect to start a new session")
		}()
	}
	if managed != nil && (mode == "aether" || mode == "psiphon" || mode == "tor") {
		go superviseNativeLiveness(ctx, managed, mode, managed.watchProbe, func() {
			stopFailedProxySession(session, "Native tunnel stopped answering; reconnecting")
		})
	}
	go func() {
		<-core.Done()
		if ctx.Err() == nil {
			// A failed Go listener also tears down the platform VPN, rather
			// than leaving a TUN pointed at a dead local SOCKS endpoint.
			failure := "Go proxy listener stopped unexpectedly"
			if err := core.Err(); err != nil {
				failure = err.Error()
			}
			stopFailedProxySession(session, failure)
		}
	}()
	return encodeReport(currentReportLocked()), nil
}

func stopLocked() {
	if activeProxy == nil {
		return
	}
	s := activeProxy
	activeProxy = nil
	s.cancel()
	s.core.Stop()
	down, up := sessionTraffic(s)
	earlierDown += down
	earlierUp += up
	if s.automatic != nil {
		s.automatic.stop()
	}
	s.closeDNS()
	if s.localCores != nil {
		s.localCores.stop()
	}
	if s.native != nil {
		s.native.stop()
	}
	if s.carrier != nil {
		s.carrier.stop()
	}
}

func CancelProxyStart() {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	proxyGeneration++
	if pendingProxy != nil {
		pendingProxy.cancel()
	}
}

// stopFailedProxySession owns teardown for asynchronous core failures. Match
// the session before touching the TUN, and serialize with attachment/manual
// stop using the same lock order as AttachVpnTun (vpnMu, then proxyMu).
func stopFailedProxySession(session *proxySession, failure string) {
	vpnMu.Lock()
	defer vpnMu.Unlock()
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if session == nil || activeProxy != session {
		return
	}
	stopVpnTunLocked()
	proxyFailure = failure
	stopLocked()
}

// StopProxy terminates listeners and active proxied streams.
func StopProxy() string {
	// Keep attachment and teardown serialized until the old proxy is gone.
	// Android still owns the TUN fd and closes it during service teardown.
	vpnMu.Lock()
	defer vpnMu.Unlock()
	proxyMu.Lock()
	defer proxyMu.Unlock()
	stopVpnTunLocked()
	proxyGeneration++
	if pendingProxy != nil {
		pendingProxy.cancel()
		pendingProxy = nil
	}
	proxyFailure = ""
	stopLocked()
	return encodeReport(currentReportLocked())
}
