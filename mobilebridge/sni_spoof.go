package mobilebridge

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
)

func StartAndroidSNISpoofProxy(domain, nativeDir, privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) || !filepath.IsAbs(nativeDir) {
		return "", errors.New("SNI Spoof requires app-private files and packaged native Xray")
	}
	return startProxyConfigured(context.Background(), "sni-spoof", strings.TrimSpace(domain), nil, nativeDir, "", privateDir, false)
}
