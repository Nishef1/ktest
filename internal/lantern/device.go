// Package lantern manages the standalone Lantern (Radiance) core process and
// multi-region server pool caching. It does not bundle or download binaries.
package lantern

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Country describes one selectable Lantern exit country.
type Country struct {
	Code  string `json:"code"`
	Label string `json:"label"`
}

// LocalePair holds a locale/timezone hint passed to Lantern when fetching
// region-diverse server lists.
type LocalePair struct {
	Locale   string
	Timezone string
}

var (
	// SupportedCountries lists the country codes Lantern's pool reliably surfaces.
	SupportedCountries = []Country{
		{Code: "DE", Label: "Germany"},
		{Code: "NL", Label: "Netherlands"},
		{Code: "SE", Label: "Sweden"},
		{Code: "IT", Label: "Italy"},
		{Code: "GB", Label: "United Kingdom"},
		{Code: "US", Label: "United States"},
		{Code: "CA", Label: "Canada"},
		{Code: "SG", Label: "Singapore"},
		{Code: "JP", Label: "Japan"},
		{Code: "KR", Label: "South Korea"},
	}

	defaultRegions = []LocalePair{
		{Locale: "fa-IR", Timezone: "Asia/Tehran"},
		{Locale: "en-US", Timezone: "America/New_York"},
		{Locale: "en-SG", Timezone: "Asia/Singapore"},
		{Locale: "hi-IN", Timezone: "Asia/Kolkata"},
		{Locale: "en-CA", Timezone: "America/Toronto"},
		{Locale: "fr-FR", Timezone: "Europe/Paris"},
	}

	countryRegions = map[string][]LocalePair{
		"KR": {{Locale: "zh-CN", Timezone: "Asia/Shanghai"}, {Locale: "zh-CN", Timezone: "Asia/Shanghai"}},
		"JP": {{Locale: "ar-AE", Timezone: "Asia/Dubai"}, {Locale: "zh-CN", Timezone: "Asia/Shanghai"}},
		"SG": {{Locale: "zh-CN", Timezone: "Asia/Shanghai"}, {Locale: "ar-AE", Timezone: "Asia/Dubai"}},
		"US": {{Locale: "ar-AE", Timezone: "Asia/Dubai"}, {Locale: "en-US", Timezone: "America/New_York"}},
	}
)

// NormalizeCountry validates and uppercases a 2-letter ISO country code,
// returning "" for empty/auto values.
func NormalizeCountry(raw string) string {
	cc := strings.ToUpper(strings.TrimSpace(raw))
	if cc == "" || cc == "AUTO" || cc == "ANY" {
		return ""
	}
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return cc
}

// RegionsFor returns locale/timezone hints prioritized for country.
func RegionsFor(country string) []LocalePair {
	cc := NormalizeCountry(country)
	extra := countryRegions[cc]
	out := make([]LocalePair, 0, len(extra)+len(defaultRegions))
	out = append(out, extra...)
	out = append(out, defaultRegions...)
	return out
}

// RankOutbound scores a Lantern outbound transport (lower is better).
// Salamander-obfuscated Hysteria2 ("hysteria2x") and VLESS survive filtered
// mobile networks far better than plain Linode Hysteria2.
func RankOutbound(outboundType, tag string) int {
	t := strings.ToLower(strings.TrimSpace(outboundType))
	lowTag := strings.ToLower(tag)
	switch {
	case t == "hysteria2x":
		return 0
	case t == "vless":
		return 1
	case t == "shadowsocks":
		return 2
	case t == "hysteria2" && !strings.Contains(lowTag, "linode"):
		return 2
	case t == "samizdat":
		return 3
	case t == "vmess":
		return 4
	default:
		return 9
	}
}

// EnsureDeviceID returns the persistent 16-hex device ID in dir, creating one
// with mode 0600 if absent or malformed.
func EnsureDeviceID(dir string) (string, error) {
	path := filepath.Join(dir, "device_id.txt")
	if raw, err := os.ReadFile(path); err == nil {
		id := strings.ToLower(strings.TrimSpace(string(raw)))
		if len(id) == 16 && isHex(id) {
			return id, nil
		}
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// BinaryNames returns candidate executable filenames for the current platform.
func BinaryNames() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{"lantern.exe"}
	case "android":
		return []string{"liblantern.so", "lantern"}
	default:
		return []string{"liblantern.so", "lantern"}
	}
}

// FindBinary locates a Lantern binary inside any of searchDirs.
func FindBinary(searchDirs ...string) string {
	names := BinaryNames()
	for _, dir := range searchDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				return candidate
			}
		}
	}
	return ""
}
