package mobilebridge

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/Nishef1/ktest/internal/xraycfg"
)

func SNISpoofDefaultDomain() string {
	return xraycfg.DefaultSNISpoofDomain
}

func StartAndroidSNISpoofProxy(domain, nativeDir, privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) || !filepath.IsAbs(nativeDir) {
		return "", errors.New("SNI Spoof requires app-private files and packaged native Xray")
	}
	return startProxyConfigured(context.Background(), "sni-spoof", xraycfg.StandaloneSNISpoofDomain(domain), nil, nativeDir, "", privateDir, false)
}
