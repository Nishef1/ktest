package mobilebridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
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

func ValidateAetherTransportLocation(handshakeVia, nat64, opener, goolExitLoc string) error {
	_, err := aether.ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc)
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

func ValidateAetherMultiSNI(spec string) error {
	_, err := aether.ParseMultiSNI(spec)
	return err
}
