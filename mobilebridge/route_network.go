package mobilebridge

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"sync"

	"github.com/Nishef1/ktest/internal/packetdesync"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

// The Android caller sets an ephemeral OS network handle before connecting.
// This is not an SSID, BSSID, operator ID or device identifier. It keys what
// was learned about the current network (classification, stall penalties).
var routeNetworkMu sync.Mutex
var routeNetworkToken string

func SetRouteNetworkToken(token string) error {
	if len(token) == 0 || len(token) > 96 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return errors.New("active Android network identity is unavailable")
	}
	routeNetworkMu.Lock()
	routeNetworkToken = token
	routeNetworkMu.Unlock()
	packetdesync.SetActiveNetworkKey(token)
	return nil
}

func currentRouteNetworkToken() string {
	routeNetworkMu.Lock()
	defer routeNetworkMu.Unlock()
	return routeNetworkToken
}

// routeNetworkHash identifies the current network inside on-disk caches
// without storing the Android network handle itself.
func routeNetworkHash() string {
	sum := sha256.Sum256([]byte("ktest-route-network:" + currentRouteNetworkToken()))
	return hex.EncodeToString(sum[:8])
}

func routeWorkActive() bool {
	proxyMu.Lock()
	active := activeProxy != nil || pendingProxy != nil
	proxyMu.Unlock()
	return active || nativeComparisonActive.Load() || manualTLSActive.Load() || manualIdentityActive.Load()
}

func routeProbeTLS(upstream smartproxy.Upstream, privateDir string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if upstream.Takeover != nil {
		// The internal probe explicitly opts into this app's existing public CA.
		// This does not install it, broaden its constraints or imply that native
		// X/Instagram clients trust a user CA. Upstream TLS remains verified.
		if cert := routeTargetsPublicCA(privateDir); cert != nil {
			roots, err := x509.SystemCertPool()
			if err != nil {
				roots = x509.NewCertPool()
			}
			roots.AddCert(cert)
			config.RootCAs = roots
		}
	}
	return config
}
