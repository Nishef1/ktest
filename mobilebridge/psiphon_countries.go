package mobilebridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Nishef1/ktest/internal/aether"
)

const (
	psiphonCountriesFile   = "psiphon-countries.json"
	psiphonCountriesMarker = "psiphon can leave from:"
)

var (
	builtinPsiphonCountries = strings.Fields("AT AU BE BR CA CH CZ DE DK ES FI FR GB ID IE IN IT JP LT NL NO PL RO RS SE SG US")
	psiphonCountriesMu      sync.Mutex
)

func parsePsiphonCountries(message string) []string {
	_, list, found := strings.Cut(message, psiphonCountriesMarker)
	if !found {
		return nil
	}
	return validCountryCodes(strings.Fields(list))
}

func validCountryCodes(codes []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, code := range codes {
		normalized, err := aether.NormalizeRegion(code)
		if err != nil || normalized == "" || seen[normalized] || len(out) == 250 {
			continue
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	return out
}

func rememberPsiphonCountries(privateDir string, codes []string) {
	if len(codes) == 0 || !realPrivateDirectory(privateDir) {
		return
	}
	raw, err := json.Marshal(codes)
	if err != nil {
		return
	}
	psiphonCountriesMu.Lock()
	defer psiphonCountriesMu.Unlock()
	path := filepath.Join(privateDir, psiphonCountriesFile)
	if os.WriteFile(path+".tmp", raw, 0600) == nil {
		_ = os.Rename(path+".tmp", path)
	}
}

func PsiphonCountries(privateDir string) string {
	codes := builtinPsiphonCountries
	if realPrivateDirectory(privateDir) {
		psiphonCountriesMu.Lock()
		raw, err := os.ReadFile(filepath.Join(privateDir, psiphonCountriesFile))
		psiphonCountriesMu.Unlock()
		var saved []string
		if err == nil && json.Unmarshal(raw, &saved) == nil {
			if valid := validCountryCodes(saved); len(valid) > 0 {
				codes = valid
			}
		}
	}
	return strings.Join(codes, ",")
}
