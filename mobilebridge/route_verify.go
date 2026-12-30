package mobilebridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionpolicy"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/quickcheck"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/sockswire"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

const realVerifyURL = "https://www.gstatic.com/generate_204"

type routeVerification struct {
	OK        bool                       `json:"ok"`
	TimedOut  bool                       `json:"timed_out,omitempty"`
	LatencyMS int64                      `json:"latency_ms"`
	Region    string                     `json:"region,omitempty"`
	Detail    string                     `json:"detail"`
	Media     []quickcheck.MediaPlatform `json:"media,omitempty"`
}

const (
	mediaCheckBudget      = 18 * time.Second
	verifyCleanupGrace    = 12 * time.Second
	quickEnrollmentExtra  = 75 * time.Second
	quickEnrollmentMemory = 10 * time.Minute
)

type verifyLimits struct {
	launch, media time.Duration
}

type routeVerifier func(ctx context.Context, limits verifyLimits, mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (routeVerification, error)

var (
	routeVerifyMu        sync.Mutex
	routeVerifyCancel    context.CancelFunc
	routeVerifyDone      chan struct{}
	quickEnrollmentTried = map[string]time.Time{}
)

func CancelRouteVerification() {
	routeVerifyMu.Lock()
	cancel := routeVerifyCancel
	routeVerifyMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func AwaitRouteVerification(milliseconds int64) bool {
	routeVerifyMu.Lock()
	done := routeVerifyDone
	routeVerifyMu.Unlock()
	if done == nil {
		return true
	}
	timer := time.NewTimer(time.Duration(milliseconds) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func routeVerifyBudget(mode string) time.Duration {
	switch mode {
	case "tor":
		return 5 * time.Minute
	case "aether", "psiphon":
		return 4 * time.Minute
	case "lantern":
		return 2 * time.Minute
	default:
		return time.Minute
	}
}

func quickVerifyBudget(mode, method string) time.Duration {
	switch mode {
	case "tor":
		return 150 * time.Second
	case "psiphon":
		return 100 * time.Second
	case "lantern":
		return 75 * time.Second
	case "aether":
		if strings.HasPrefix(method, "gool-") || strings.HasPrefix(method, "mim-") || method == "wiw" {
			return 90 * time.Second
		}
		return time.Minute
	default:
		return 40 * time.Second
	}
}

func enrollmentExtra(mode, method, stateDir string, now time.Time) time.Duration {
	if mode != "aether" {
		return 0
	}
	profiles, err := aether.ParseProfiles(aether.DefaultProfiles, "", "")
	if err != nil {
		return 0
	}
	extra := time.Duration(0)
	routeVerifyMu.Lock()
	defer routeVerifyMu.Unlock()
	for _, p := range aether.FilterMethod(aether.ProfilesForMode(profiles, mode), method) {
		required := aether.IdentityRequirements(p)
		if len(required) == 0 || aether.CheckIdentity(filepath.Join(stateDir, required[0].Name), required[0].Protocol) == nil {
			continue
		}
		if tried, ok := quickEnrollmentTried[required[0].Protocol]; ok && now.Sub(tried) < quickEnrollmentMemory {
			continue
		}
		quickEnrollmentTried[required[0].Protocol] = now
		extra = quickEnrollmentExtra
	}
	return extra
}

func VerifyRoute(mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (string, error) {
	return runRouteVerification(verifyLimits{routeVerifyBudget(mode), mediaCheckBudget}, verifyCleanupGrace, verifyRoute,
		mode, method, upstream, viaFast, libraryDir, privateDir)
}

func VerifyRouteQuick(mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (string, error) {
	launch := quickVerifyBudget(mode, method) + enrollmentExtra(mode, method, filepath.Join(privateDir, "aether"), time.Now())
	return runRouteVerification(verifyLimits{launch, mediaCheckBudget}, verifyCleanupGrace, verifyRoute,
		mode, method, upstream, viaFast, libraryDir, privateDir)
}

func runRouteVerification(limits verifyLimits, grace time.Duration, verify routeVerifier, mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) || !filepath.IsAbs(libraryDir) {
		return "", errors.New("testing requires app-private files and the packaged cores")
	}
	if !proxyStartMu.TryLock() {
		return "", errors.New("finish or cancel the current connection before testing")
	}
	if proxyRunning() {
		proxyStartMu.Unlock()
		return "", errors.New("disconnect before testing a protocol")
	}
	if nativeComparisonActive.Load() || manualIdentityActive.Load() || cdnScanRunning() {
		proxyStartMu.Unlock()
		return "", errors.New("finish the running scan or comparison before testing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), limits.launch+limits.media)
	defer cancel()
	done := make(chan struct{})
	routeVerifyMu.Lock()
	routeVerifyCancel, routeVerifyDone = cancel, done
	routeVerifyMu.Unlock()
	type verdict struct {
		result routeVerification
		err    error
	}
	finished := make(chan verdict, 1)
	go func() {
		defer func() {
			routeVerifyMu.Lock()
			routeVerifyCancel, routeVerifyDone = nil, nil
			routeVerifyMu.Unlock()
			proxyStartMu.Unlock()
			close(done)
		}()
		result, err := verify(ctx, limits, mode, method, strings.TrimSpace(upstream), viaFast, libraryDir, privateDir)
		finished <- verdict{result, err}
	}()
	var out verdict
	select {
	case out = <-finished:
	case <-ctx.Done():
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case out = <-finished:
		case <-timer.C:
			out = verdict{err: fmt.Errorf("%w; its core is still closing", context.DeadlineExceeded)}
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "", errors.New("test canceled")
	}
	result := out.result
	if out.err != nil {
		result = routeVerification{LatencyMS: -1, Detail: out.err.Error()}
		if errors.Is(out.err, context.DeadlineExceeded) {
			result.TimedOut = true
			result.Detail = fmt.Sprintf("No working route within %d seconds. %s", int(limits.launch.Seconds()), out.err)
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func verifyRoute(ctx context.Context, limits verifyLimits, mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (routeVerification, error) {
	launch, stopLaunch := context.WithTimeout(ctx, limits.launch)
	defer stopLaunch()
	switch mode {
	case "balanced", "fast":
		return verifySmartRoute(launch, ctx, limits.media, libraryDir, privateDir)
	case "sni-spoof":
		cores, err := launchAndroidSNISpoof(launch, libraryDir, privateDir, xraycfg.StandaloneSNISpoofDomain(method))
		if err != nil {
			return routeVerification{}, err
		}
		defer cores.stop()
		if len(cores.upstreams) == 0 {
			return routeVerification{}, errors.New("the SNI Spoof helper did not start")
		}
		policy, err := startSpoofPolicy(cores.upstreams)
		if err != nil {
			return routeVerification{}, err
		}
		defer policy.Stop()
		address := policy.SOCKS.Addr().String()
		rtt, err := tunnelLatency(launch, address)
		if err != nil {
			return routeVerification{}, err
		}
		return withMedia(ctx, limits.media, address, routeVerification{OK: true, LatencyMS: rtt, Detail: "HTTPS passed through the helper"}), nil
	case "aether", "psiphon", "tor", "lantern", "mozilla":
	default:
		return routeVerification{}, fmt.Errorf("mode %q cannot be tested", mode)
	}
	if mode == "aether" && upstream != "" {
		checked, err := verifyLocalUpstream(launch, upstream)
		if err != nil {
			return routeVerification{}, err
		}
		return withMedia(ctx, limits.media, checked.Address, verifiedRoute(launch, checked)), nil
	}
	native := &nativeOptions{
		method: method, libraryDir: libraryDir, stateDir: filepath.Join(privateDir, "aether"),
		privateDir: privateDir, viaFast: viaFast,
	}
	managed, verified, carrier, err := launchSessionCore(launch, mode, native)
	if err != nil {
		if launch.Err() != nil && ctx.Err() == nil {
			err = fmt.Errorf("%w: %s", context.DeadlineExceeded, err)
		}
		return routeVerification{}, err
	}
	defer func() {
		managed.stop()
		if carrier != nil {
			carrier.stop()
		}
	}()
	if verified == nil {
		checked, err := waitNative(launch, mode, managed)
		if err != nil {
			return routeVerification{}, err
		}
		verified = &checked
	}
	return withMedia(ctx, limits.media, verified.Address, verifiedRoute(ctx, *verified)), nil
}

func startSpoofPolicy(upstreams []smartproxy.Upstream) (*connectionsession.Session, error) {
	config := smartproxy.Config{Upstreams: upstreams, RecoverIPHostSNI: true, DestinationFamily: currentDestinationFamily()}
	connectionpolicy.Configure("sni-spoof", &config)
	var err error
	if config.Resolve, config.Resolve6, err = connectiondns.MobileResolversPolicy("sni-spoof", "", currentDNSOverride(), config.DestinationFamily != "both"); err != nil {
		return nil, err
	}
	proxy, err := smartproxy.New(config)
	if err != nil {
		return nil, err
	}
	return connectionsession.Start(context.Background(), proxy, "127.0.0.1:0")
}

func withMedia(ctx context.Context, budget time.Duration, address string, result routeVerification) routeVerification {
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return result
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return result
	}
	result.Media = quickcheck.RunMedia(ctx, port, budget-time.Second, nil)
	return result
}

func verifiedRoute(ctx context.Context, checked observedExit) routeVerification {
	rtt, err := tunnelLatency(ctx, checked.Address)
	if err != nil {
		rtt = -1
	}
	return routeVerification{OK: true, LatencyMS: rtt, Region: checked.Region, Detail: "HTTPS passed through the tunnel"}
}

func tunnelLatency(ctx context.Context, address string) (int64, error) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rtt, _, err := probeUntilReady(bounded, nil, func(ctx context.Context) (time.Duration, int, error) {
		return probeHTTPSThroughSOCKS(ctx, address, realVerifyURL, nil)
	})
	if err != nil {
		return -1, err
	}
	return rtt.Milliseconds(), nil
}

func probeUntilReady(ctx context.Context, exited <-chan struct{}, probe func(context.Context) (time.Duration, int, error)) (time.Duration, int, error) {
	for {
		rtt, code, err := probe(ctx)
		if err == nil {
			return rtt, code, nil
		}
		select {
		case <-ctx.Done():
			return 0, code, err
		case <-exited:
			return 0, code, fmt.Errorf("core exited before verification: %w", err)
		case <-time.After(time.Second):
		}
	}
}

func probeHTTPSThroughSOCKS(ctx context.Context, socksAddr, rawURL string, tlsCfg *tls.Config) (time.Duration, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, err
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	start := time.Now()
	conn, err := sockswire.Dial(ctx, socksAddr, host, port, 7*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(7 * time.Second))

	cfg := &tls.Config{ServerName: host}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}
	tconn := tls.Client(conn, cfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return 0, 0, err
	}
	defer tconn.Close()

	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	wire := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: KTest-Verify\r\nConnection: close\r\n\r\n", reqPath, req.URL.Host)
	if _, err := io.WriteString(tconn, wire); err != nil {
		return 0, 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), req)
	if err != nil {
		return 0, 0, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return time.Since(start), resp.StatusCode, nil
}

func proxyRunning() bool {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return activeProxy != nil
}

func verifySmartRoute(launch, ctx context.Context, media time.Duration, libraryDir, privateDir string) (routeVerification, error) {
	carrier, err := startFastPaths(launch, libraryDir, privateDir, true, false)
	if err != nil {
		return routeVerification{}, err
	}
	defer carrier.stop()
	result := withMedia(ctx, media+10*time.Second, carrier.address, routeVerification{LatencyMS: -1})
	open, total := 0, 0
	for _, platform := range result.Media {
		for _, item := range platform.Items {
			total++
			if item.State == quickcheck.MediaOpen {
				open++
			}
		}
	}
	result.OK = open > 0
	result.Detail = fmt.Sprintf("%d of %d pages, photos and videos open on local routes", open, total)
	if result.OK {
		if rtt, err := tunnelLatency(ctx, carrier.address); err == nil {
			result.LatencyMS = rtt
		}
	}
	return result, nil
}
