package mobilebridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// The Android "F&F and MASQUE SNI" settings: auto (measured per network) or
// a fixed value each. Read when a connection builds its Aether profiles.
var (
	aetherTLSMu   sync.Mutex
	aetherTLSOpts = tlsshape.Options{Fingerprint: tlsshape.Auto, SNI: tlsshape.Auto, Fragment: tlsshape.Auto}
)

// ValidateAetherTLS checks a draft without modifying the active core.
func ValidateAetherTLS(fingerprint, masqueSNI, fragment string) error {
	_, err := tlsshape.ParseOptions(fingerprint, masqueSNI, fragment)
	return err
}

// SetAetherTLS sets the options for a future offline measurement.
func SetAetherTLS(fingerprint, masqueSNI, fragment string) error {
	o, err := tlsshape.ParseOptions(fingerprint, masqueSNI, fragment)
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

// mobileTLSShape is the shape of a connection's profiles. With measure, a
// missing or stale calibration of this network is made (bounded); without,
// only a saved one is used.
func mobileTLSShape(ctx context.Context, privateDir string, measure bool) (tlsshape.Options, *tlsshape.Result) {
	o := currentAetherTLS()
	path, key := tlsCalibrationPath(privateDir), tlsNetworkKey()
	if r, ok := tlsshape.Cached(path, key, o); ok {
		return o, &r
	}
	if !measure || path == "" || key == "" {
		return o, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if r, ok := tlsshape.Ensure(cctx, path, key, o, tlsCalibrationConfig(privateDir)); ok {
		return o, &r
	}
	return o, nil
}

// shapeProfiles applies the session's F&F and MASQUE name (before carriers).
func shapeProfiles(profiles []aether.Profile, o tlsshape.Options, r *tlsshape.Result) []aether.Profile {
	return tlsshape.Apply(profiles, o, r)
}

// A network that blocks every MASQUE gateway must not pay the entire
// calibration budget again on every Connect. Explicit Measure remains available.
var autoTLSMu sync.Mutex
var autoTLSRecent = map[string]time.Time{}

func allowAutoTLSProbe(network, options string, now time.Time) bool {
	if network == "" {
		return false
	}
	key := network + ":" + options
	autoTLSMu.Lock()
	defer autoTLSMu.Unlock()
	if when, found := autoTLSRecent[key]; found && now.Sub(when) < 10*time.Minute {
		return false
	}
	autoTLSRecent[key] = now
	return true
}

var calibrateMu sync.Mutex
var manualTLSActive atomic.Bool

// Reserve the same offline admission gate as route tests and native comparisons.
// Do not hold proxyStartMu during network I/O: competing operations fail fast.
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

// CalibrateAetherTLS measures this network now (the "Measure" button) and
// returns a summary. It dials WARP's gateways directly, so it refuses to run
// while the proxy or VPN is up, where it would measure the tunnel instead.
func CalibrateAetherTLS(privateDir string) (string, error) {
	release, err := beginManualTLSCalibration()
	if err != nil {
		return "", err
	}
	defer release()
	o := currentAetherTLS()
	key := tlsNetworkKey()
	if key == "" {
		return "", errors.New("cannot measure without a stable network identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := tlsshape.Calibrate(ctx, o, tlsCalibrationConfig(privateDir))
	if tlsNetworkKey() != key || currentAetherTLS().Key() != o.Key() {
		return "", errors.New("network or TLS settings changed during measurement; result not saved")
	}
	if err := tlsshape.Save(tlsCalibrationPath(privateDir), key, r); err != nil {
		return "", fmt.Errorf("measurement completed but could not save: %w", err)
	}
	return summarizeCalibration(r), nil
}

// AetherTLSResults returns only this network's fresh saved results, never
// launches a core or sends a new probe.
func AetherTLSResults(privateDir string) string {
	return aetherTLSResultsForOptions(privateDir, currentAetherTLS())
}

// AetherTLSResultsForOptions reads saved results for explicit preferences,
// rather than relying on whichever settings were last applied to the bridge.
func AetherTLSResultsForOptions(privateDir, fingerprint, sni, fragment string) (string, error) {
	o, err := tlsshape.ParseOptions(fingerprint, sni, fragment)
	if err != nil {
		return "", err
	}
	return aetherTLSResultsForOptions(privateDir, o), nil
}

func aetherTLSResultsForOptions(privateDir string, o tlsshape.Options) string {
	r, ok := tlsshape.Cached(tlsCalibrationPath(privateDir), tlsNetworkKey(), o)
	if !ok {
		return ""
	}
	var lines []string
	appendTrials := func(family string, result tlsshape.Result) {
		lines = append(lines, family)
		for _, t := range result.Trials {
			lines = append(lines, fmt.Sprintf("%s · %d/%d · %.0f ms", t.Shape, t.OK, t.Attempts, t.MS))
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
		return fmt.Sprintf("Saved measured winner: %s · %d/%d gateway replies · %.0f ms. Real tunnel verification still required.", winner.Shape, winner.OK, winner.Attempts, winner.MS)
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
