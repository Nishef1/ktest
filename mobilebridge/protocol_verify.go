package mobilebridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/sockswire"
)

const realVerifyURL = "https://www.gstatic.com/generate_204"

// VerifyProtocolReal performs a Carbon-style real end-to-end check for one
// entry in allProtocolEntries: starts the actual backend on a temporary
// loopback SOCKS5 port, fetches real HTTPS generate_204 WITH certificate
// verification through that tunnel, measures true RTT, updates
// protoPingResults, and unconditionally tears the temporary backend down.
func VerifyProtocolReal(entryID, libraryDir, privateDir string) (string, error) {
	entry, ok := findProtocolEntry(entryID)
	if !ok {
		return "", fmt.Errorf("unknown protocol entry %q", entryID)
	}
	if !proxyStartMu.TryLock() {
		return "", errors.New("disconnect or finish connecting before running real verification")
	}
	defer proxyStartMu.Unlock()
	if proxyRunning() {
		return "", errors.New("disconnect first to verify a protocol in isolation")
	}

	// Budgets include the core's own gateway scan or circuit build.
	budget := 20 * time.Second
	switch entry.Mode {
	case "aether", "mozilla":
		budget = 45 * time.Second
	case "psiphon":
		budget = 60 * time.Second
	case "lantern":
		budget = 100 * time.Second
	case "tor":
		budget = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	protoPingMu.Lock()
	protoVerifyCancel = cancel
	protoPingMu.Unlock()
	defer func() {
		cancel()
		protoPingMu.Lock()
		protoVerifyCancel = nil
		protoPingMu.Unlock()
	}()

	res := verifyProtocolEntry(ctx, entry, libraryDir, privateDir)
	updateProtoPingResult(res)
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func findProtocolEntry(id string) (ProtocolEntry, bool) {
	for _, e := range allProtocolEntries() {
		if e.ID == id {
			return e, true
		}
	}
	return ProtocolEntry{}, false
}

func updateProtoPingResult(res ProtocolPingResult) {
	protoPingMu.Lock()
	defer protoPingMu.Unlock()
	replaced := false
	for i := range protoPingResults {
		if protoPingResults[i].ID == res.ID {
			protoPingResults[i] = res
			replaced = true
			break
		}
	}
	if !replaced {
		protoPingResults = append(protoPingResults, res)
	}
	sortProtocolPingResults(protoPingResults)
}

func proxyRunning() bool {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	return activeProxy != nil
}

func verifyProtocolEntry(ctx context.Context, entry ProtocolEntry, libraryDir, privateDir string) ProtocolPingResult {
	stateDir := ""
	if privateDir != "" {
		stateDir = filepath.Join(privateDir, "aether")
	}
	opts := nativeOptions{
		method:            entry.Method,
		libraryDir:        libraryDir,
		stateDir:          stateDir,
		privateDir:        privateDir,
		skipGatewayMemory: true,
		diagnostic:        true,
	}

	var socksAddr string
	var cleanup func()
	var exited <-chan struct{} // closes if the temporary core dies early

	switch entry.Mode {
	case "aether", "psiphon", "tor":
		if libraryDir == "" || stateDir == "" {
			return baseResult(entry, "unavailable", -1, "Missing core directory or app-private storage")
		}
		if entry.Mode == "aether" {
			profile, err := verifyAetherProfile(entry, privateDir)
			if err != nil {
				return baseResult(entry, "unavailable", -1, err.Error())
			}
			opts.profile = &profile
		}
		core, err := launchNative(ctx, entry.Mode, opts)
		if err != nil {
			return baseResult(entry, "unreachable", -1, err.Error())
		}
		socksAddr, exited = core.address, core.done
		cleanup = core.stop

	case "mozilla":
		if privateDir == "" {
			return baseResult(entry, "unavailable", -1, "Missing app-private storage")
		}
		core, err := launchMozillaManaged(ctx, opts)
		if err != nil {
			return baseResult(entry, "unreachable", -1, err.Error())
		}
		socksAddr, exited = core.address, core.done
		cleanup = core.stop

	case "lantern":
		core, err := launchLanternManaged(ctx, opts)
		if err != nil {
			return baseResult(entry, "unavailable", -1, err.Error())
		}
		socksAddr, exited = core.address, core.done
		cleanup = core.stop

	case "balanced", "fast":
		carrier, err := startFastCarrier(ctx, libraryDir, privateDir)
		if err != nil {
			return baseResult(entry, "unreachable", -1, err.Error())
		}
		socksAddr = carrier.address
		cleanup = carrier.stop

	case "sni-spoof":
		cores, err := launchAndroidSNISpoof(ctx, libraryDir, privateDir, entry.SNI)
		if err != nil {
			return baseResult(entry, "unavailable", -1, err.Error())
		}
		if len(cores.upstreams) == 0 {
			cores.stop()
			return baseResult(entry, "unavailable", -1, "SNI Spoof helper did not start")
		}
		socksAddr = cores.upstreams[0].Addr
		cleanup = cores.stop

	default:
		return baseResult(entry, "unavailable", -1, "Unsupported protocol mode")
	}

	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()

	rtt, code, err := probeUntilReady(ctx, exited, func(ctx context.Context) (time.Duration, int, error) {
		return probeHTTPSThroughSOCKS(ctx, socksAddr, realVerifyURL, nil)
	})
	if err != nil {
		return baseResult(entry, "unreachable", -1, "Real HTTPS failed: "+err.Error())
	}
	res := baseResult(entry, "verified", rtt.Milliseconds(), fmt.Sprintf("Real HTTPS %d · %d ms", code, rtt.Milliseconds()))
	res.Verified = true
	return res
}

// verifyAetherProfile picks the profile the row advertises, so that testing the
// STUN, IPv6 or a named-SNI row never silently runs another variant.
func verifyAetherProfile(entry ProtocolEntry, privateDir string) (aether.Profile, error) {
	profiles, err := nativeAdaptiveCandidates(false, "", "", privateDir, entry.Method)
	if err != nil {
		return aether.Profile{}, err
	}
	node := ""
	if entry.Variant == "udp-stun" {
		node = "udp-stun"
	}
	for _, p := range profiles {
		if p.Has("-6") != (entry.IPVersion == "v6") || p.ExitNode() != node || p.Has("--ech") || p.LocalCarrier() {
			continue
		}
		// Only the named-SNI rows carry a host name as their variant.
		if entry.Method == "masque-h2" && strings.Contains(entry.Variant, ".") {
			p = withMASQUESNI(p, entry.Variant)
		}
		return p, nil
	}
	return aether.Profile{}, fmt.Errorf("%s is not available with the current settings or network", entry.Label)
}

func withMASQUESNI(p aether.Profile, name string) aether.Profile {
	args := make([]string, 0, len(p.Args)+2)
	for i := 0; i < len(p.Args); i++ {
		if p.Args[i] == "--masque-sni" {
			i++
			continue
		}
		args = append(args, p.Args[i])
	}
	p.Args = append(args, "--masque-sni", name)
	return p
}

// probeUntilReady retries while a freshly started core is still connecting.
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

// probeHTTPSThroughSOCKS sends a real HTTPS GET through socksAddr, verifying
// TLS certificate validity unless a test TLSConfig is passed.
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
