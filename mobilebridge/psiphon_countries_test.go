package mobilebridge

import (
	"strings"
	"testing"
)

func TestPsiphonCountriesFollowTheCore(t *testing.T) {
	dir := t.TempDir()
	if got := PsiphonCountries(dir); !strings.Contains(got, "NL") || strings.Contains(got, "AQ") {
		t.Fatalf("built-in list: %q", got)
	}
	log := newStageLog()
	log.onPsiphonCountries = func(codes []string) { rememberPsiphonCountries(dir, codes) }
	_, _ = log.Write([]byte("[2026-12-30T22:54:16.730Z INFO  aether::psiphon] [*] psiphon can leave from: DE nl DE bad1 US\n"))
	if got := PsiphonCountries(dir); got != "DE,NL,US" {
		t.Fatalf("learned list: %q", got)
	}
	_, _ = log.Write([]byte("[2026-12-30T22:54:17.730Z INFO  aether::psiphon] [*] psiphon can leave from: 12\n"))
	if got := PsiphonCountries(dir); got != "DE,NL,US" {
		t.Fatalf("an unusable list replaced the saved one: %q", got)
	}
}
