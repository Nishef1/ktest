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

	"github.com/Nishef1/ktest/internal/quickcheck"
	"github.com/Nishef1/ktest/internal/sockswire"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

const realVerifyURL = "https://www.gstatic.com/generate_204"

type routeVerification struct {
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	Region    string `json:"region,omitempty"`
	Detail    string `json:"detail"`
}

var (
	routeVerifyMu     sync.Mutex
	routeVerifyCancel context.CancelFunc
)

func CancelRouteVerification() {
	routeVerifyMu.Lock()
	cancel := routeVerifyCancel
	routeVerifyMu.Unlock()
	if cancel != nil {
		cancel()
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

func VerifyRoute(mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) || !filepath.IsAbs(libraryDir) {
		return "", errors.New("testing requires app-private files and the packaged cores")
	}
	if !proxyStartMu.TryLock() {
		return "", errors.New("finish or cancel the current connection before testing")
	}
	defer proxyStartMu.Unlock()
	if proxyRunning() {
		return "", errors.New("disconnect before testing a protocol")
	}
	if nativeComparisonActive.Load() || manualIdentityActive.Load() || cdnScanRunning() {
		return "", errors.New("finish the running scan or comparison before testing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeVerifyBudget(mode))
	routeVerifyMu.Lock()
	routeVerifyCancel = cancel
	routeVerifyMu.Unlock()
	defer func() {
		cancel()
		routeVerifyMu.Lock()
		routeVerifyCancel = nil
		routeVerifyMu.Unlock()
	}()
	result, err := verifyRoute(ctx, mode, method, strings.TrimSpace(upstream), viaFast, libraryDir, privateDir)
	if errors.Is(ctx.Err(), context.Canceled) {
		return "", errors.New("test canceled")
	}
	if err != nil {
		result = routeVerification{LatencyMS: -1, Detail: err.Error()}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func verifyRoute(ctx context.Context, mode, method, upstream string, viaFast bool, libraryDir, privateDir string) (routeVerification, error) {
	switch mode {
	case "balanced", "fast":
		return verifySmartRoute(ctx, libraryDir, privateDir)
	case "sni-spoof":
		cores, err := launchAndroidSNISpoof(ctx, libraryDir, privateDir, xraycfg.StandaloneSNISpoofDomain(method))
		if err != nil {
			return routeVerification{}, err
		}
		defer cores.stop()
		if len(cores.upstreams) == 0 {
			return routeVerification{}, errors.New("the SNI Spoof helper did not start")
		}
		rtt, err := tunnelLatency(ctx, cores.upstreams[0].Addr)
		if err != nil {
			return routeVerification{}, err
		}
		return routeVerification{OK: true, LatencyMS: rtt, Detail: "HTTPS passed through the helper"}, nil
	case "aether", "psiphon", "tor", "lantern", "mozilla":
	default:
		return routeVerification{}, fmt.Errorf("mode %q cannot be tested", mode)
	}
	if mode == "aether" && upstream != "" {
		checked, err := verifyLocalUpstream(ctx, upstream)
		if err != nil {
			return routeVerification{}, err
		}
		return verifiedRoute(ctx, checked), nil
	}
	native := &nativeOptions{
		method: method, libraryDir: libraryDir, stateDir: filepath.Join(privateDir, "aether"),
		privateDir: privateDir, viaFast: viaFast,
	}
	managed, verified, carrier, err := launchSessionCore(ctx, mode, native)
	if err != nil {
		return routeVerification{}, err
	}
	defer func() {
		managed.stop()
		if carrier != nil {
			carrier.stop()
		}
	}()
	if verified == nil {
		checked, err := waitNative(ctx, mode, managed)
		if err != nil {
			return routeVerification{}, err
		}
		verified = &checked
	}
	return verifiedRoute(ctx, *verified), nil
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

func verifySmartRoute(ctx context.Context, libraryDir, privateDir string) (routeVerification, error) {
	carrier, err := startFastCarrier(ctx, libraryDir, privateDir)
	if err != nil {
		return routeVerification{}, err
	}
	defer carrier.stop()
	_, portText, err := net.SplitHostPort(carrier.address)
	if err != nil {
		return routeVerification{}, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return routeVerification{}, err
	}
	open, total, latency := 0, 0, int64(-1)
	for _, site := range quickcheck.RunSites(ctx, port, 30*time.Second, nil) {
		if site.Skipped {
			continue
		}
		total++
		if site.Success {
			open++
		}
	}
	if open > 0 {
		if rtt, err := tunnelLatency(ctx, carrier.address); err == nil {
			latency = rtt
		}
	}
	return routeVerification{OK: open > 0, LatencyMS: latency, Detail: fmt.Sprintf("%d of %d sites open on local routes", open, total)}, nil
}
