package tlsshape

import (
	"slices"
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

func TestOneExitCountryCoversEveryWARPTransportUnlessItHasItsOwn(t *testing.T) {
	o, _ := ParseOptions("none", "auto", "auto")
	var err error
	o.Transport.Routes, err = aether.ParseRouteOptions(`{"exit_country":"nl","wg_country":"GB"}`)
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aether.Profile{
		{Label: "H2", Args: []string{"--masque", "--h2"}},
		{Label: "H3", Args: []string{"--masque", "--h3"}},
		{Label: "WG", Args: []string{"--wg"}},
		{Label: "Gool", Args: []string{"--gool", "--h2"}},
		{Label: "MiM", Args: []string{"--mim", "--h2"}},
		{Label: "WiW", Args: []string{"--gool-classic"}},
	}
	got := ApplyForCore(profiles, o, nil, "v2.5.4")
	seen := map[string]string{}
	for _, p := range got {
		if !p.Has("--handshake-via") {
			seen[p.Label] = p.Value("--exit-loc")
		}
	}
	for label, want := range map[string]string{"H2": "NL", "H3": "NL", "WG": "GB", "Gool": "NL", "MiM": "NL", "WiW": "NL"} {
		if seen[label] != want {
			t.Errorf("%s accepts %q, want %q", label, seen[label], want)
		}
	}
	if !slices.ContainsFunc(got, func(p aether.Profile) bool { return p.Value("--handshake-via") == "NL" }) {
		t.Error("HTTP/3 does not also try a helper in that country")
	}
	o.Transport.GoolExitLoc = "FI"
	for _, p := range ApplyForCore(profiles[3:4], o, nil, "v2.5.4") {
		if p.Value("--exit-loc") != "FI" {
			t.Errorf("Gool's own country gave way to the shared one: %q", p.Value("--exit-loc"))
		}
	}
}
