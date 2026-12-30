package tlsshape

import (
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func TestSingleExitCountryAlsoTriesAHelperThere(t *testing.T) {
	p := aether.Profile{Label: "H3", Args: []string{"--masque", "--h3"}}
	for country, helper := range map[string]string{"DE": "DE", "DE,NL": "", "!IR": "", "": ""} {
		o, _ := ParseOptions("none", "auto", "auto")
		o.Transport.Routes.MasqueCountry = country
		got := ApplyForCore([]aether.Profile{p}, o, nil, "v2.5.4")
		found := ""
		for i, candidate := range got {
			if candidate.Value("--exit-loc") != country {
				t.Fatalf("%q: candidate %d accepts %q", country, i, candidate.Value("--exit-loc"))
			}
			if candidate.Has("--handshake-via") {
				if i == 0 {
					t.Fatalf("%q: the direct route is not first", country)
				}
				found = candidate.Value("--handshake-via")
			}
		}
		if found != helper {
			t.Fatalf("%q: helper %q, want %q", country, found, helper)
		}
	}
}
