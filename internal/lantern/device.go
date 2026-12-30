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

var (
	SupportedCountries = []Country{
		{Code: "DE", Label: "Germany"},
		{Code: "NL", Label: "Netherlands"},
		{Code: "PL", Label: "Poland"},
		{Code: "SE", Label: "Sweden"},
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
