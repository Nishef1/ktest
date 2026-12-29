package mobilebridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

var (
	aetherTLSMu   sync.Mutex
	aetherTLSOpts = tlsshape.Options{Fingerprint: tlsshape.Auto, SNI: tlsshape.Auto, Fragment: tlsshape.Auto}
)

func ValidateAetherTLS(fingerprint, masqueSNI, fragment string) error {
	if _, err := tlsshape.ParseOptions(fingerprint, masqueSNI, fragment); err != nil {
		return err
	}
	// A comma-separated list is the Aether v2.5.0+ multi-SNI form; validate
	// it with the same parser the core options use.
	if strings.Contains(masqueSNI, ",") {
		return ValidateAetherMultiSNI(masqueSNI)
	}
	return nil
}

// ValidateAetherTransportForMethod rejects --handshake-via / --nat64 values
// that cannot apply to the explicitly selected method (handshake-via needs
// masque-h3, nat64 needs gool), instead of silently dropping them.
func ValidateAetherTransportForMethod(method, handshakeVia, nat64, opener string) error {
	o, err := aether.ParseTransportOptions(handshakeVia, nat64, opener)
	if err != nil {
		return err
	}
	return aether.ValidateTransportForMethod(method, o)
}

func AetherCoreVersion() string {
	m, err := aether.AndroidBundleManifest()
	if err != nil {
		return ""
	}
	return m.Version
}

func AetherModernOptionsAvailable() bool {
	return tlsshape.SupportsModernCore(AetherCoreVersion())
}

func ValidateAetherTransport(handshakeVia, nat64, opener string) error {
	_, err := aether.ParseTransportOptions(handshakeVia, nat64, opener)
	return err
}

func SetAetherTLS(fingerprint, masqueSNI, fragment string) error {
	return SetAetherTLSAdvanced(fingerprint, masqueSNI, fragment, "", "", "")
}

func ValidateAetherTransportLocation(handshakeVia, nat64, opener, goolExitLoc string) error {
	_, err := aether.ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc)
	return err
}

func SetAetherTLSAdvanced(fingerprint, masqueSNI, fragment, handshakeVia, nat64, opener string) error {
	return SetAetherTLSLocation(fingerprint, masqueSNI, fragment, handshakeVia, nat64, opener, "")
}

func ValidateAetherRouteOptions(raw string) error {
	_, err := aether.ParseRouteOptions(raw)
	return err
}

func NormalizeAetherRouteSettings(raw, sni string, socks, http int) (string, error) {
	r, err := aether.ParseRouteOptions(raw)
	if err == nil {
		err = r.ValidateSNI(strings.ToLower(strings.TrimSpace(sni)))
	}
	if err == nil {
		err = r.ValidateListeners(fmt.Sprintf("127.0.0.1:%d", socks), fmt.Sprintf("127.0.0.1:%d", http))
	}
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(r)
	return string(data), err
}

func AetherUsesCustomTLS(raw string) (bool, error) {
	r, err := aether.ParseRouteOptions(raw)
	return r.CustomTLS(), err
}

func SetAetherTLSLocation(fingerprint, masqueSNI, fragment, handshakeVia, nat64, opener, goolExitLoc string) error {
	return SetAetherTLSRouteOptions(fingerprint, masqueSNI, fragment, handshakeVia, nat64, opener, goolExitLoc, "")
}

func SetAetherTLSRouteOptions(fingerprint, masqueSNI, fragment, handshakeVia, nat64, opener, goolExitLoc, routes string) error {
	o, err := tlsshape.ParseOptions(fingerprint, masqueSNI, fragment)
	if err != nil {
		return err
	}
	o.Transport, err = aether.ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc)
	if err != nil {
		return err
	}
	o.Transport.Routes, err = aether.ParseRouteOptions(routes)
	if err == nil {
		err = o.Transport.Routes.ValidateSNI(o.SNI)
	}
	if err != nil {
		return err
	}
	if !proxyStartMu.TryLock() {
		return errors.New("finish startup before changing TLS settings")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() || cdnScanRunning() {
		return errors.New("finish active operations before changing TLS settings")
	}
	aetherTLSMu.Lock()
	aetherTLSOpts = o
	aetherTLSMu.Unlock()
	return nil
}

func currentAetherTLS() tlsshape.Options {
	aetherTLSMu.Lock()
	defer aetherTLSMu.Unlock()
	return aetherTLSOpts
}

func tlsCalibrationPath(privateDir string) string {
	if privateDir == "" {
		return ""
	}
	return filepath.Join(privateDir, "aether", "tls-calibration.json")
}

func tlsNetworkKey() string {
	network := currentRouteNetworkToken()
	if network == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("ktest-tls-network:" + network))
	return hex.EncodeToString(sum[:16])
}

func tlsCalibrationConfig(privateDir string) tlsshape.Config {
	return tlsshape.Config{
		Candidates: tlsshape.CandidatesFrom(filepath.Join(privateDir, "aether", "masque-lastconn.toml")),
		SkipIPv6:   currentOuterIPv6() == 1,
	}
}

func mobileTLSShape(ctx context.Context, privateDir string, measure bool) (tlsshape.Options, *tlsshape.Result) {
	o := currentAetherTLS()
	if !o.AutomaticShaping() {
		return o, nil
	}
	path, key := tlsCalibrationPath(privateDir), tlsNetworkKey()
	if r, ok := tlsshape.Cached(path, key, o); ok {
		return o, &r
	}
	if !measure || o.Transport.Routes.CustomTLS() || path == "" || key == "" {
		return o, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if r, ok := tlsshape.Ensure(cctx, path, key, o, tlsCalibrationConfig(privateDir)); ok {
		return o, &r
	}
	return o, nil
}

func nativeTLSCalibrationEligible(method string, options tlsshape.Options) bool {
	if !options.AutomaticShaping() || options.Transport.Routes.CustomTLS() || (options.Fingerprint != tlsshape.Auto && options.Fragment != tlsshape.Auto && options.SNI != tlsshape.Auto && !strings.Contains(options.SNI, ",")) {
		return false
	}
	switch method {
	case "", "auto", "masque-h2", "gool-h2", "mim-h2":
		return true
	default:
		return false
	}
}

func nativeSNIRecoveryEligible(method string, options tlsshape.Options) bool {
	return nativeTLSCalibrationEligible(method, options) && (options.SNI == tlsshape.Auto || strings.Contains(options.SNI, ","))
}

func refreshMobileTLSShape(ctx context.Context, privateDir string, force bool) bool {
	o := currentAetherTLS()
	path, key := tlsCalibrationPath(privateDir), tlsNetworkKey()
	if !o.AutomaticShaping() || path == "" || key == "" || ctx.Err() != nil {
		return false
	}
	if !force {
		if _, ok := tlsshape.Cached(path, key, o); ok {
			return false
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r := tlsshape.Calibrate(cctx, o, tlsCalibrationConfig(privateDir))
	if ctx.Err() != nil || tlsNetworkKey() != key || currentAetherTLS().Key() != o.Key() {
		return false
	}
	if !r.Reached() {
		return false
	}
	return tlsshape.Save(path, key, r) == nil && r.Reached()
}

func shapeProfiles(profiles []aether.Profile, o tlsshape.Options, r *tlsshape.Result) []aether.Profile {
	return tlsshape.Apply(profiles, o, r)
}

var calibrateMu sync.Mutex
var manualTLSActive atomic.Bool
var manualTLSProgress struct {
	sync.Mutex
	status   string
	cancel   context.CancelFunc
	stopping bool
}

func AetherTLSCalibrationStatus() string {
	manualTLSProgress.Lock()
	defer manualTLSProgress.Unlock()
	return manualTLSProgress.status
}

func CancelAetherTLSCalibration() {
	manualTLSProgress.Lock()
	defer manualTLSProgress.Unlock()
	if manualTLSProgress.cancel != nil {
		manualTLSProgress.stopping = true
		manualTLSProgress.status = "Stopping TLS measurement…"
		manualTLSProgress.cancel()
	}
}

func beginManualTLSCalibration() (func(), error) {
	if !calibrateMu.TryLock() {
		return nil, errors.New("a measurement is already running")
	}
	if !proxyStartMu.TryLock() {
		calibrateMu.Unlock()
		return nil, errors.New("finish the current startup before measuring TLS")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() || cdnScanRunning() {
		calibrateMu.Unlock()
		return nil, errors.New("disconnect and finish other offline operations before measuring TLS")
	}
	manualTLSActive.Store(true)
	return func() {
		manualTLSActive.Store(false)
		calibrateMu.Unlock()
	}, nil
}

func CalibrateAetherTLS(privateDir string) (string, error) {
	release, err := beginManualTLSCalibration()
	if err != nil {
		return "", err
	}
	defer release()
	o := currentAetherTLS()
	if !o.AutomaticShaping() {
		return "", errors.New("TLS calibration requires automatic Aether shaping")
	}
	if o.Transport.Routes.CustomTLS() {
		return "", errors.New("normal TLS measurement is incompatible with custom TLS or upstream settings")
	}
	key := tlsNetworkKey()
	if key == "" {
		return "", errors.New("cannot measure without a stable network identity")
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, stop := context.WithTimeout(parent, 90*time.Second)
	defer stop()
	manualTLSProgress.Lock()
	manualTLSProgress.status = "Checking reachable gateways"
	manualTLSProgress.stopping = false
	manualTLSProgress.cancel = cancel
	manualTLSProgress.Unlock()
	defer func() {
		manualTLSProgress.Lock()
		manualTLSProgress.status = ""
		manualTLSProgress.cancel = nil
		manualTLSProgress.stopping = false
		manualTLSProgress.Unlock()
	}()
	config := tlsCalibrationConfig(privateDir)
	config.GatewayLimit = 4
	completed, passed := 0, 0
	config.Progress = func(t tlsshape.Trial) {
		manualTLSProgress.Lock()
		defer manualTLSProgress.Unlock()
		if manualTLSProgress.stopping {
			return
		}
		completed++
		if t.OK > 0 {
			passed++
		}
		manualTLSProgress.status = fmt.Sprintf("%d TLS combinations checked · %d answered", completed, passed)
	}
	r := tlsshape.Calibrate(ctx, o, config)
	if parent.Err() != nil {
		return "Measurement cancelled; previous results kept.", nil
	}
	if tlsNetworkKey() != key || currentAetherTLS().Key() != o.Key() {
		return "", errors.New("network or TLS settings changed during measurement; result not saved")
	}
	if !r.Reached() {
		return summarizeCalibration(r) + "\nNo successful measurement; previous results kept.", nil
	}
	manualTLSProgress.Lock()
	if parent.Err() != nil || manualTLSProgress.stopping {
		manualTLSProgress.Unlock()
		return "Measurement cancelled; previous results kept.", nil
	}
	err = tlsshape.Save(tlsCalibrationPath(privateDir), key, r)
	manualTLSProgress.Unlock()
	if err != nil {
		return "", fmt.Errorf("measurement completed but could not save: %w", err)
	}
	return summarizeCalibration(r), nil
}

func AetherTLSResultsForOptions(privateDir, fingerprint, sni, fragment string) (string, error) {
	o, err := tlsshape.ParseOptions(fingerprint, sni, fragment)
	if err != nil {
		return "", err
	}
	return aetherTLSResultsForOptions(privateDir, o), nil
}

func AetherTLSResultsForRouteOptions(privateDir, fingerprint, sni, fragment, handshakeVia, nat64, opener, goolExitLoc, raw string) (string, error) {
	o, err := tlsshape.ParseOptions(fingerprint, sni, fragment)
	if err != nil {
		return "", err
	}
	o.Transport, err = aether.ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc)
	if err != nil {
		return "", err
	}
	o.Transport.Routes, err = aether.ParseRouteOptions(raw)
	if err != nil {
		return "", err
	}
	if o.Transport.Routes.CustomTLS() {
		return "Normal TLS measurement is not applicable to these settings.", nil
	}
	return aetherTLSResultsForOptions(privateDir, o), nil
}

func aetherTLSResultsForOptions(privateDir string, o tlsshape.Options) string {
	var lines []string
	for _, carrier := range []bool{false, true} {
		key := nativeTLSHistoryKeyForCarrier(privateDir, o, carrier)
		if key == "" {
			continue
		}
		scope := "without optional Fast"
		if carrier {
			scope = "with optional Fast enabled"
		}
		for _, method := range []string{"auto", "masque-h2", "masque-h3", "wireguard", "gool-h2", "gool-h3"} {
			hint, ok := freshNativeHint(privateDir, nativeMeasuredKey(key, method))
			if !ok {
				continue
			}
			summary := hint.Summary
			if summary == "" {
				summary = "Previously verified candidate"
			}
			lines = append(lines, "Saved "+method+" measurement ("+scope+"): "+summary)
			lines = append(lines, "Measured "+hint.Checked.Format("2006-01-02 15:04")+". Reuse requires a compatible current profile and a successful connection check.")
		}
		if live, ok := freshNativeHint(privateDir, key); ok {
			lines = append(lines, "Last verified connection ("+scope+"): "+live.Checked.Format("2006-01-02 15:04"))
		}
	}
	r, ok := tlsshape.Cached(tlsCalibrationPath(privateDir), tlsNetworkKey(), o)
	if !ok {
		return strings.Join(lines, "\n")
	}
	appendTrials := func(family string, result tlsshape.Result) {
		lines = append(lines, family)
		for _, t := range result.Trials {
			lines = append(lines, fmt.Sprintf("%s · TLS replies %d/%d · %.0f ms (not tunnel proof)", t.Shape, t.OK, t.Attempts, t.MS))
		}
	}
	appendTrials("IPv4 carrier", r)
	if r.IPv6 != nil {
		appendTrials("IPv6 carrier", *r.IPv6)
	}
	return strings.Join(lines, "\n")
}

func summarizeCalibration(r tlsshape.Result) string {
	if r.IPv6 != nil {
		six := *r.IPv6
		r.IPv6 = nil
		return "IPv4 carrier: " + summarizeCalibration(r) + "\nIPv6 carrier: " + summarizeCalibration(six)
	}
	if len(r.Gateways) == 0 {
		return "No WARP HTTP/2 gateway accepted a TCP connection: the addresses themselves are blocked, which F&F cannot change."
	}
	if !r.Reached() {
		return "No MASQUE hello reached WARP's gateway; profiles keep their order."
	}
	pick := func(v string) string {
		if v == "" {
			return "none passed"
		}
		return v
	}
	if winner, ok := tlsshape.Winner(&r, currentAetherTLS()); ok {
		return fmt.Sprintf("Saved preliminary TLS candidate: %s · %d/%d gateway replies · %.0f ms. Real tunnel verification still required.", winner.Shape, winner.OK, winner.Attempts, winner.MS)
	}
	passed := 0
	for _, t := range r.Trials {
		if t.OK > 0 {
			passed++
		}
	}
	return fmt.Sprintf("SNI %s · fingerprint %s · F&F twin %s · fragment %s · %d of %d shapes passed",
		pick(r.SNI), pick(r.Fingerprint), pick(r.AltFingerprint), pick(r.Fragment), passed, len(r.Trials))
}

func ValidateAetherMultiSNI(spec string) error {
	_, err := aether.ParseMultiSNI(spec)
	return err
}

func PreferredAetherFingerprint(method string, ipv6 bool) string {
	return tlsshape.PreferredFingerprint(method, ipv6)
}
