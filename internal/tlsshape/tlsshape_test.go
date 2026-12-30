package tlsshape

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
)

func localTLSServer(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gateway"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2"},
		// Like WARP's gateway: a client certificate is demanded.
		ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().String()
}

// Every fingerprint and fragment form completes a real handshake, so a
// timeout on a live network is the network, not the hello.
func TestProbeShapesHandshake(t *testing.T) {
	addr := localTLSServer(t)
	for _, f := range Fingerprints {
		for _, frag := range []string{NoFragment, DefaultFragment, "1-3/0-1", "100-200/0-5", ExitNodeMask} {
			if _, err := Probe(context.Background(), addr, Shape{DefaultSNI, f.Name, frag}); err != nil {
				t.Errorf("%s %s: %v", f.Name, frag, err)
			}
		}
	}
}

func TestOptions(t *testing.T) {
	o, err := ParseOptions("", " Semi-Python ", "")
	if err == nil {
		t.Fatalf("a fingerprint name is not a server name: %+v", o)
	}
	o, err = ParseOptions(" Semi-Python ", "", "")
	if err != nil || o.Fingerprint != SemiPython || o.SNI != Auto || o.Fragment != Auto {
		t.Fatalf("%+v %v", o, err)
	}
	for _, bad := range [][3]string{{"safari", "", ""}, {"", "1.2.3.4", ""}, {"", "https://x.com", ""}, {"", "", "8-16"}, {"", "", "0/1"}, {"", "", "20-10/1"}} {
		if _, err := ParseOptions(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if o, err := ParseOptions("", "A.example.com., b.example.com", "off"); err != nil || o.SNI != "a.example.com,b.example.com" || o.Fragment != "off" {
		t.Fatalf("%+v %v", o, err)
	}
}

// PattNG's AetherFingerprint arguments, exactly.
func TestFingerprintArgs(t *testing.T) {
	sp, _ := FingerprintByName(SemiPython)
	if got := strings.Join(sp.Args(), " "); !strings.HasPrefix(got, "--tls-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:") || !strings.HasSuffix(got, " --disable-grease") {
		t.Fatal(got)
	}
	if c, _ := FingerprintByName(Chrome); c.Args() != nil {
		t.Fatal("Chrome is the core default and adds nothing")
	}
	for _, f := range Fingerprints {
		if n := len(strings.Split(f.Ciphers, ":")); f.Name != Chrome && n != len(f.ids) {
			t.Errorf("%s: %d names, %d ids", f.Name, n, len(f.ids))
		}
	}
}

func fakeProbe(pass func(Shape) bool) ProbeFunc {
	return func(_ context.Context, _ string, s Shape) (time.Duration, error) {
		if pass(s) {
			return 100 * time.Millisecond, nil
		}
		return 0, errors.New("timeout")
	}
}

func TestCalibrateChoosesWhatPasses(t *testing.T) {
	o, _ := ParseOptions("", "", "")
	r := Calibrate(context.Background(), o, Config{Gateways: []string{"g1"}, Probe: fakeProbe(func(s Shape) bool {
		return s.SNI != DefaultSNI && s.Fragment != DefaultFragment
	})})
	if r.SNI == "" || r.SNI == DefaultSNI || r.Fingerprint != Chrome || r.AltFingerprint != SemiPython || r.Fragment == DefaultFragment || r.Fragment == "" {
		t.Fatalf("%+v", r)
	}
	// Only the cut hello passes: the names are measured again with the mask.
	r = Calibrate(context.Background(), o, Config{Gateways: []string{"g1"}, Probe: fakeProbe(func(s Shape) bool {
		return s.Fragment == ExitNodeMask
	})})
	if r.SNI != DefaultSNI || !r.Reached() {
		t.Fatalf("name not found through the mask: %+v", r)
	}
	// Fixed choices are measured, not replaced.
	o, _ = ParseOptions("go", "a.example.com", "off")
	r = Calibrate(context.Background(), o, Config{Gateways: []string{"g1"}, Probe: fakeProbe(func(Shape) bool { return true })})
	for _, tr := range r.Trials {
		if tr.Fingerprint != Go || tr.SNI != "a.example.com" || tr.Fragment != NoFragment {
			t.Fatalf("fixed choice not honored: %+v", tr)
		}
	}
}

func TestReachableGatewaysSkipsRefused(t *testing.T) {
	addr := localTLSServer(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	if got := ReachableGateways(context.Background(), []string{closed, addr}, 2); len(got) != 1 || got[0] != addr {
		t.Fatal(got)
	}
}

func TestApplyAndOrder(t *testing.T) {
	profiles, err := aether.ParseProfiles(aether.DefaultProfiles, "ECH", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	auto, _ := ParseOptions("", "", "")
	r := &Result{SNI: "speed.cloudflare.com", Fingerprint: Chrome, AltFingerprint: Go, Fragment: "100-200/0-5", Gateways: []string{"g"}}
	shaped := applyProfiles(profiles, auto, r, false)
	var twin, fragmented *aether.Profile
	for i, p := range shaped {
		if p.Label == "WARP, MASQUE over HTTP/2, F&F go" {
			twin = &shaped[i]
		}
		if p.Label == "WARP, MASQUE over HTTP/2, fragmented" {
			fragmented = &shaped[i]
		}
		if p.Method() == "masque-h2" && !p.Has("--ech") && !p.Has("-6") && p.Value("--masque-sni") != "speed.cloudflare.com" {
			t.Errorf("%s: measured name not applied", p.Label)
		}
		if p.Has("--ech") && p.Has("--masque-sni") {
			t.Errorf("%s: ECH hides the name; --masque-sni would change only the inner one", p.Label)
		}
	}
	if twin == nil || twin.Value("--tls-ciphers") == "" || !twin.Has("--disable-grease") {
		t.Fatalf("no F&F twin: %+v", twin)
	}
	if fragmented == nil || fragmented.Value("--fragment-size") != "100-200" || fragmented.Value("--fragment-delay") != "0-5" {
		t.Fatalf("measured fragment range not applied: %+v", fragmented)
	}
	// Exit-node twins drop Aether's own fragment ranges with the flag.
	for _, p := range aether.WithExitNodesOptions(shaped, false) {
		if p.ExitNode() != "" && (p.Has("--fragment") || p.Has("--fragment-size") || p.Has("--fragment-delay")) {
			t.Fatalf("%s keeps Aether fragmentation under the exit-node mask", p.Label)
		}
	}

	// Measured: Chrome's whole hello fails, the F&F twin passes.
	r.Trials = []Trial{
		{Shape: Shape{"speed.cloudflare.com", Chrome, NoFragment}, Attempts: 2},
		{Shape: Shape{"speed.cloudflare.com", Go, NoFragment}, Attempts: 2, OK: 2, MS: 90},
	}
	ordered := Order(aether.WithExitNodesOptions(applyProfiles(profiles, auto, r, false), false), r)
	if ordered[0].Label != "WARP, MASQUE over HTTP/2, F&F go" {
		t.Fatalf("passing twin not first: %s", ordered[0].Label)
	}
	at := map[string]int{}
	for i, p := range ordered {
		at[p.Label] = i
	}
	// MASQUE and MASQUE-in-MASQUE H2 send the same failing hello: both go
	// after the profiles the calibration does not model, such as HTTP/3.
	if at["WARP, MASQUE over HTTP/2"] < at["WARP, MASQUE over HTTP/3"] || at["WARP, MASQUE-in-MASQUE H2"] < at["WARP, MASQUE over HTTP/3"] {
		t.Fatalf("failing hello not after unmeasured profiles: %v", at)
	}

	// A fixed fingerprint applies to every MASQUE profile, H3 too, and adds
	// no twin; fragment off removes Aether's fragmentation.
	fixed, _ := ParseOptions("semi-python", "x.example.com", "off")
	for _, p := range Apply(profiles, fixed, nil) {
		if strings.Contains(p.Label, "F&F") || p.Has("--fragment") {
			t.Fatalf("%s: fixed options must not add twins or keep fragmentation", p.Label)
		}
		if (p.Method() == "masque-h3" || p.Method() == "masque-h2") && p.Value("--tls-ciphers") == "" {
			t.Fatalf("%s: fixed fingerprint missing", p.Label)
		}
	}
	if Apply(profiles, fixed, nil)[0].Value("--masque-sni") != "x.example.com" {
		t.Fatal("fixed SNI missing")
	}
}

// The tuned name and fragment ranges do not change a profile's identity, so
// its per-network history survives a new calibration.
func TestTunedValuesKeepProfileID(t *testing.T) {
	a := aether.Profile{Label: "x", Args: []string{"--masque", "--h2", "--fragment", "--masque-sni", "a.example.com", "--fragment-size", "1-3", "--fragment-delay", "0-1"}}
	b := aether.Profile{Label: "x", Args: []string{"--masque", "--h2", "--fragment", "--masque-sni", "b.example.com", "--fragment-size", "100-200", "--fragment-delay", "0-5"}}
	if a.ID() != b.ID() {
		t.Fatal("tuned values changed the profile ID")
	}
}

func TestCandidatesFromLastConnection(t *testing.T) {
	path := t.TempDir() + "/masque-lastconn.toml"
	text := "peer = \"162.159.198.77:443\"\nrecent = [\"162.159.198.8:443\", \"10.0.0.1:2408\"]\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got := CandidatesFrom(path)
	if got[0] != "162.159.198.77:443" || got[1] != "162.159.198.8:443" || len(got) != len(Gateways)+len(IPv6Gateways)+1 {
		t.Fatal(got)
	}
}

func TestMeasuredWinnerAppliedAsExactCombination(t *testing.T) {
	o, _ := ParseOptions("auto", "auto", "auto")
	r := &Result{Options: o.Key(), SNI: DefaultSNI, Fingerprint: Chrome, Fragment: DefaultFragment,
		Trials: []Trial{
			{Shape: Shape{DefaultSNI, Chrome, NoFragment}, Attempts: 2, OK: 2, MS: 100},
			{Shape: Shape{"speed.cloudflare.com", Firefox, "16-32/2-10"}, Attempts: 2, OK: 2, MS: 85},
			{Shape: Shape{DefaultSNI, Go, NoFragment}, Attempts: 2, OK: 1, MS: 10},
		}}
	p := aether.Profile{Label: "test", Args: []string{"--masque", "--h2"}}
	profiles := Order(Apply([]aether.Profile{p}, o, r), r)
	shape, ok := shapeOf(profiles[0])
	if !ok || shape != r.Trials[1].Shape {
		t.Fatalf("runtime shape %v, want %v", shape, r.Trials[1].Shape)
	}
	if len(profiles) < 2 {
		t.Fatal("no fallback")
	}
	if _, ok := Winner(r, Options{Fingerprint: Go, SNI: Auto, Fragment: Auto}); ok {
		t.Fatal("stale options accepted")
	}
}

func TestHistoryKeySeparatesTunedValues(t *testing.T) {
	a := aether.Profile{Label: "x", Args: []string{"--masque", "--h2", "--masque-sni", "a.example.com"}}
	b := aether.Profile{Label: "x", Args: []string{"--masque", "--h2", "--masque-sni", "b.example.com"}}
	if a.ID() != b.ID() || HistoryKey(a) == HistoryKey(b) {
		t.Fatal("history conflates different tuned SNI values")
	}
}

func TestWinnerPreservesMaskAndExplicitOff(t *testing.T) {
	o, _ := ParseOptions("auto", "auto", "auto")
	r := &Result{Options: o.Key(), Trials: []Trial{
		{Shape: Shape{DefaultSNI, Go, ExitNodeMask}, Attempts: 2, OK: 2, MS: 90},
		{Shape: Shape{DefaultSNI, Chrome, NoFragment}, Attempts: 2, OK: 1, MS: 10},
	}}
	p := aether.Profile{Label: "test", Args: []string{"--masque", "--h2"}}
	got := Order(Apply([]aether.Profile{p}, o, r), r)
	if got[0].ExitNode() != ExitNodeMask || got[0].Has("--fragment") {
		t.Fatal("winner's exact mask not applied")
	}
	o.Fragment = "off"
	r.Options = o.Key()
	got = Apply([]aether.Profile{p}, o, r)
	for _, candidate := range got {
		if candidate.ExitNode() != "" || candidate.Has("--fragment") {
			t.Fatal("explicit off violated")
		}
	}
}

func TestSeparateCarrierFamilyWinners(t *testing.T) {
	o, _ := ParseOptions("auto", "auto", "auto")
	r := &Result{Options: o.Key(), Trials: []Trial{
		{Shape: Shape{DefaultSNI, Firefox, NoFragment}, Attempts: 2, OK: 2, MS: 90},
	}, IPv6: &Result{Options: o.Key(), Trials: []Trial{
		{Shape: Shape{"speed.cloudflare.com", Go, "16-32/2-10"}, Attempts: 2, OK: 2, MS: 80},
	}}}
	profiles := []aether.Profile{
		{Label: "v4", Args: []string{"--masque", "--h2"}},
		{Label: "v6", Args: []string{"--masque", "--h2", "-6"}},
	}
	got := Order(Apply(profiles, o, r), r)
	if !got[0].Has("-6") || Prediction(r, got[0]) != "hello passed calibration" {
		t.Fatalf("IPv6 measured winner not first: %v", got[0])
	}
	if got[0].Value("--tls-ciphers") == "" || got[0].Value("--masque-sni") != "speed.cloudflare.com" {
		t.Fatal("IPv6 did not get its own tuple")
	}
	r.IPv6 = nil
	if Prediction(r, got[0]) != "" {
		t.Fatal("IPv6 credited with IPv4 evidence")
	}
}

func TestManualTLSOverridesExistingFlagsAndKeepsProtocolScope(t *testing.T) {
	o, err := ParseOptions("chrome", "a.example.com,b.example.com", "16-32/2-5")
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aether.Profile{
		{Label: "h2", Args: []string{"--masque", "--h2", "--masque-sni=old.example.com", "--no-fragment", "--fragment-size", "1-3", "--fragment-delay=9"}},
		{Label: "gool", Args: []string{"--gool", "--h2"}},
		{Label: "mim", Args: []string{"--mim", "--h2"}},
		{Label: "chain", Args: []string{"--masque", "--h2", "--psiphon"}},
		{Label: "h3", Args: []string{"--masque", "--h3"}},
		{Label: "ech", Args: []string{"--masque", "--h2", "--ech", "auto"}},
		{Label: "wg", Args: []string{"--wg"}},
	}
	got := applyProfiles(profiles, o, &Result{SNI: "outside.example.com"}, true)
	seen := map[string]bool{}
	for _, p := range got {
		seen[p.Label] = true
		if p.Label == "wg" {
			if p.Has("--masque-sni") || p.Has("--fragment") {
				t.Fatal("WireGuard acquired incompatible TLS flags")
			}
			continue
		}
		if p.Value("--masque-sni") != "a.example.com,b.example.com" || p.Has("--no-fragment") {
			t.Fatalf("manual SNI not preserved: %+v", p)
		}
		if p.Label == "h3" {
			if p.Has("--fragment") || p.Has("--fragment-size") {
				t.Fatal("H3 acquired TCP fragmentation")
			}
		} else if !p.Has("--fragment") || p.Value("--fragment-size") != "16-32" || p.Value("--fragment-delay") != "2-5" {
			t.Fatalf("manual fragment not preserved: %+v", p)
		}
	}
	if seen["ech"] || !seen["h2"] || !seen["gool"] || !seen["mim"] || !seen["chain"] || !seen["h3"] || !seen["wg"] {
		t.Fatalf("incorrect protocol scope: %v", seen)
	}
	o.Fragment = "off"
	for _, p := range Apply(profiles, o, nil) {
		if p.Has("--fragment") || p.Has("--fragment-size") || p.Has("--fragment-delay") {
			t.Fatalf("manual off retained fragmentation: %+v", p)
		}
	}
}

func TestCanonicalManualFragmentAndFingerprint(t *testing.T) {
	o, err := ParseOptions("chrome", "auto", " 016 - 032 / 02 - 05 ")
	if err != nil || o.Fragment != "16-32/2-5" {
		t.Fatalf("noncanonical manual fragment: %+v %v", o, err)
	}
	p := aether.Profile{Label: "old", Args: []string{"--masque", "--h2", "--tls-ciphers=old", "--disable-grease"}}
	got := Apply([]aether.Profile{p}, o, nil)
	if len(got) != 1 || got[0].Has("--tls-ciphers") || got[0].Has("--disable-grease") ||
		got[0].Value("--fragment-size") != "16-32" {
		t.Fatalf("manual settings lost to profile flags: %+v", got)
	}
}

func TestNativeMultiSNIPreservesManualFallbacks(t *testing.T) {
	o, err := ParseOptions("chrome", "first.example.com,second.example.com,third.example.com", "off")
	if err != nil {
		t.Fatal(err)
	}
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	r := &Result{SNI: "second.example.com"}
	got := applyProfiles([]aether.Profile{p}, o, r, true)
	if len(got) != 1 || got[0].Value("--masque-sni") != "second.example.com,first.example.com,third.example.com" {
		t.Fatalf("native fallback list not preserved: %+v", got)
	}
	if _, ok := shapeOf(got[0]); ok {
		t.Fatal("multi-SNI list reported as a measured single handshake")
	}
	legacy := applyProfiles([]aether.Profile{p}, o, r, false)
	if len(legacy) != 3 || legacy[0].Value("--masque-sni") != "second.example.com" {
		t.Fatalf("legacy fallback list not preserved: %+v", legacy)
	}
	for _, version := range []string{"v2.5.0", "v2.5.1", "v3.0.0"} {
		if !SupportsModernCore(version) {
			t.Fatal(version)
		}
	}
	for _, version := range []string{"", "v2.4.0", "invalid"} {
		if SupportsModernCore(version) {
			t.Fatal(version)
		}
	}
}

func TestNativeAutoSNIWithoutCalibration(t *testing.T) {
	o, _ := ParseOptions("chrome", "auto", "off")
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}}
	got := applyProfiles([]aether.Profile{p}, o, nil, true)
	if len(got) != 1 || got[0].Value("--masque-sni") != strings.Join(SNICandidates[:12], ",") {
		t.Fatalf("auto fallback inventory missing: %+v", got)
	}
}

func TestModernTransportOptionsRespectProtocolAndCoreVersion(t *testing.T) {
	o, _ := ParseOptions("chrome", "fixed.example.com", "off")
	var err error
	o.Transport, err = aether.ParseTransportOptions("de", "gb,nl,gb", "stun")
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aether.Profile{
		{Label: "H2", Args: []string{"--masque", "--h2"}},
		{Label: "H3", Args: []string{"--masque", "--h3"}},
		{Label: "H3 v6", Args: []string{"--masque", "--h3", "-6"}},
		{Label: "Gool", Args: []string{"--gool", "--h2"}},
		{Label: "Gool H3", Args: []string{"--gool", "--h3"}},
		{Label: "WG", Args: []string{"--wg"}},
	}
	modern := ApplyForCore(profiles, o, nil, "v2.5.1")
	if len(modern) != 5 {
		t.Fatalf("unexpected eligible profiles: %+v", modern)
	}
	for _, p := range modern {
		switch p.Label {
		case "H3":
			if p.Value("--handshake-via") != "DE" || p.Value("--opener") != "stun" || p.Has("--nat64") {
				t.Fatalf("incorrect H3 options: %+v", p)
			}
		case "Gool", "Gool H3":
			if p.Value("--nat64") != "GB,NL" || p.Has("--handshake-via") {
				t.Fatalf("incorrect Gool options: %+v", p)
			}
			if p.Label == "Gool" && p.Has("--opener") {
				t.Fatalf("incorrect Gool options: %+v", p)
			}
		default:
			if p.Has("--handshake-via") || p.Has("--nat64") || p.Has("--opener") {
				t.Fatalf("unrelated transport received options: %+v", p)
			}
		}
	}
	for _, p := range aether.WithExitNodesOptions(modern, false) {
		if p.Has("--handshake-via") && p.Has("--upstream") {
			t.Fatal("handshake helper must not be chained through exit-node")
		}
	}
	legacy := ApplyForCore(profiles, o, nil, "v2.4.0")
	if len(legacy) != 2 || legacy[0].Label != "H2" || legacy[1].Label != "WG" {
		t.Fatalf("legacy core received unavailable options: %+v", legacy)
	}
}

func TestDefaultAutoModeEnablesSTUNOpenerOnModernH3Only(t *testing.T) {
	o, err := ParseOptions("auto", "auto", "auto")
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aether.Profile{
		{Label: "H2", Args: []string{"--masque", "--h2"}},
		{Label: "H3", Args: []string{"--masque", "--h3"}},
		{Label: "Gool H3", Args: []string{"--gool", "--h3"}},
		{Label: "WG", Args: []string{"--wg"}},
	}
	modern := ApplyForCore(profiles, o, nil, "v2.5.4")
	var h3Seen, goolH3Seen bool
	for _, p := range modern {
		switch p.Label {
		case "H3":
			h3Seen = true
			if p.Value("--opener") != "stun" {
				t.Fatalf("modern default H3 missing --opener stun: %+v", p)
			}
		case "Gool H3":
			goolH3Seen = true
			if p.Value("--opener") != "stun" {
				t.Fatalf("modern default Gool H3 missing --opener stun: %+v", p)
			}
		default:
			if p.Has("--opener") {
				t.Fatalf("non-H3 transport received --opener: %+v", p)
			}
		}
	}
	if !h3Seen || !goolH3Seen {
		t.Fatalf("expected H3 profiles to be retained: %+v", modern)
	}
	// Explicit "off" overrides the auto STUN default.
	off := o
	off.Transport, err = aether.ParseTransportOptions("off", "auto", "off")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ApplyForCore(profiles, off, nil, "v2.5.4") {
		if p.Label == "H3" && p.Value("--opener") != "off" {
			t.Fatalf("explicit opener=off was overridden: %+v", p)
		}
	}
	// Legacy v2.4.0 keeps H3 without emitting unsupported --opener.
	legacy := ApplyForCore(profiles, o, nil, "v2.4.0")
	var legacyH3 bool
	for _, p := range legacy {
		if p.Label == "H3" {
			legacyH3 = true
			if p.Has("--opener") {
				t.Fatalf("legacy v2.4.0 H3 received --opener: %+v", p)
			}
		}
	}
	if !legacyH3 {
		t.Fatalf("legacy v2.4.0 dropped H3 profile in auto mode: %+v", legacy)
	}
}

func TestModernTransportOptionsValidation(t *testing.T) {
	for _, values := range [][3]string{
		{"https://host", "auto", "auto"},
		{"off", "DE", "auto"},
		{"off", "auto", "invalid"},
	} {
		if _, err := aether.ParseTransportOptions(values[0], values[1], values[2]); err == nil {
			t.Fatalf("accepted invalid transport options %v", values)
		}
	}
}

func TestGoolExitLocationPolicy(t *testing.T) {
	o, _ := ParseOptions("chrome", "auto", "auto")
	var err error
	o.Transport, err = aether.ParseTransportOptionsWithExit("", "", "", " nl, GB,nl ")
	if err != nil || o.Transport.GoolExitLoc != "NL,GB" {
		t.Fatal(o.Transport, err)
	}
	profiles := []aether.Profile{
		{Label: "Gool H2", Args: []string{"--gool", "--h2", "--exit-loc=DE"}},
		{Label: "Gool H3", Args: []string{"--gool", "--h3"}},
		{Label: "Classic", Args: []string{"--gool-classic"}},
		{Label: "MASQUE", Args: []string{"--masque", "--h2"}},
		{Label: "Chain", Args: []string{"--gool", "--h2", "--psiphon"}},
	}
	got := ApplyForCore(profiles, o, nil, "v2.5.1")
	if len(got) != len(profiles) {
		t.Fatalf("unexpected profiles: %+v", got)
	}
	for _, p := range got {
		switch p.Label {
		case "Gool H2", "Gool H3":
			if p.Value("--exit-loc") != "NL,GB" || p.Has("--nat64") {
				t.Fatalf("incorrect country policy: %+v", p)
			}
			if aether.GoolOuterProfile(p).Has("--exit-loc") {
				t.Fatal("final country policy leaked into enrollment carrier")
			}
		default:
			if p.Has("--exit-loc") {
				t.Fatalf("unrelated exit received policy: %+v", p)
			}
		}
	}
	for _, p := range ApplyForCore(profiles, o, nil, "v2.4.0") {
		if p.Label == "Gool H2" || p.Label == "Gool H3" {
			t.Fatalf("legacy core silently ignored requested country: %+v", p)
		}
	}
	for _, bad := range []string{"!", "NL,invalid", "NL,", "NL,!IR", "Germany"} {
		if _, err := aether.NormalizeExitLocation(bad); err == nil {
			t.Fatal("accepted invalid policy", bad)
		}
	}
}

func TestIndependentAetherRoutes(t *testing.T) {
	o, _ := ParseOptions("chrome", "auto", "auto")
	var err error
	o.Transport.Routes, err = aether.ParseRouteOptions(`{"masque_country":"NL","wg_country":"GB","exit_seconds":"120","masque_peer":"162.159.198.1:443"}`)
	if err != nil {
		t.Fatal(err)
	}
	profiles := []aether.Profile{
		{Label: "MASQUE", Args: []string{"--masque", "--h2"}},
		{Label: "WG", Args: []string{"--wg"}},
		{Label: "Gool", Args: []string{"--gool", "--h2"}},
	}
	got := ApplyForCore(profiles, o, nil, "v2.5.1")
	if len(got) != 3 || got[0].Value("--exit-loc") != "NL" || got[0].Value("--peer") != "162.159.198.1:443" || got[0].Value("--exit-loc-secs") != "120" || got[1].Value("--exit-loc") != "GB" || got[2].Has("--exit-loc") {
		t.Fatalf("unexpected route options: %+v", got)
	}
}

func TestCustomECHAndH2UpstreamAreScoped(t *testing.T) {
	o, _ := ParseOptions("chrome", "auto", "auto")
	var err error
	o.Transport.Routes, err = aether.ParseRouteOptions(`{"ech_mode":"on","ech_domain":"example.org","ech_dns":"https://dns.example.org/query","tls_groups":"X25519:P-256","h2_upstream":"socks5://127.0.0.1:19080"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Transport.Routes.ValidateSNI("fixed.example.org"); err == nil {
		t.Fatal("required ECH accepted a manual SNI")
	}
	if err := o.Transport.Routes.ValidateListeners("127.0.0.1:19080"); err == nil {
		t.Fatal("self upstream accepted")
	}
	got := ApplyForCore([]aether.Profile{
		{Label: "H2", Args: []string{"--masque", "--h2"}},
		{Label: "H3", Args: []string{"--masque", "--h3"}},
		{Label: "WG", Args: []string{"--wg"}},
	}, o, nil, "v2.5.1")
	if len(got) != 3 || got[0].Value("--ech") != "auto" || got[0].Value("--upstream") == "" || got[1].Has("--upstream") || got[2].Has("--ech") {
		t.Fatalf("unexpected custom routes: %+v", got)
	}
}

func TestNoneFingerprintLeavesCoreDefault(t *testing.T) {
	o, err := ParseOptions("none", "auto", "off")
	if err != nil || o.Fingerprint != None {
		t.Fatalf("none fingerprint: %v, %v", o, err)
	}
	fp, ok := FingerprintByName(None)
	if !ok || len(fp.Args()) != 0 {
		t.Fatal("none must not add custom fingerprint flags")
	}
	p := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2", "--tls-ciphers", "custom", "--disable-grease"}}
	for _, candidate := range ApplyForCore([]aether.Profile{p}, o, nil, "2.5.1") {
		if candidate.Has("--tls-ciphers") || candidate.Has("--disable-grease") {
			t.Fatal("none retained custom fingerprint flags")
		}
	}
}

func TestTLSShapingPreservesExistingMTU(t *testing.T) {
	o, _ := ParseOptions("auto", "auto", "auto")
	base := aether.Profile{Label: "H2", Args: []string{"--masque", "--h2"}, MTU: "1360"}
	second := base
	second.MTU = "1280"
	r := &Result{Options: o.Key(), Trials: []Trial{
		{Shape: Shape{DefaultSNI, Chrome, NoFragment}, Attempts: 1, OK: 1},
	}}
	seen := map[string]bool{}
	for _, p := range ApplyForCore([]aether.Profile{base, second}, o, r, "v2.5.1") {
		if p.MTU != "1360" && p.MTU != "1280" {
			t.Fatalf("TLS shaping dropped MTU: %+v", p)
		}
		seen[p.MTU] = true
	}
	if len(seen) != 2 {
		t.Fatal("distinct MTU profiles were merged")
	}
}

func TestCoreDefaultFingerprintUsesEquivalentTrial(t *testing.T) {
	r := Result{Trials: []Trial{
		{Shape: Shape{DefaultSNI, None, NoFragment}, Attempts: 1, OK: 1},
	}}
	p := aether.Profile{Args: []string{"--masque", "--h2"}}
	if Prediction(&r, p) != "hello passed calibration" {
		t.Fatal("core default trial not recognized")
	}
}

func TestAetherShapingPolicyRespectsManualSettings(t *testing.T) {
	o, _ := ParseOptions("firefox", "example.org", "8-16/2-10")
	o.Transport.Routes.AntiDPI = "off"
	o.Transport.GoolExitLoc = "NL"
	base := aether.Profile{Label: "Gool", Args: []string{"--gool", "--h2", "--fragment", "--tls-ciphers", "custom"}, MTU: "1360"}
	got := ApplyForCore([]aether.Profile{base}, o, nil, "v2.5.1")
	if len(got) != 1 || got[0].Has("--fragment") || got[0].Has("--tls-ciphers") || got[0].Value("--exit-loc") != "NL" || got[0].MTU != "1360" {
		t.Fatalf("off policy lost route settings or retained shaping: %+v", got)
	}
	o.Transport.Routes.AntiDPI = "manual"
	got = ApplyForCore([]aether.Profile{base}, o, nil, "v2.5.1")
	if len(got) != 1 || !got[0].Has("--fragment") || got[0].Value("--masque-sni") != "example.org" {
		t.Fatalf("manual policy did not apply explicit settings: %+v", got)
	}
}

func TestOptionalH3HelperPreservesDirectAndManualPolicy(t *testing.T) {
	o, _ := ParseOptions("none", "auto", "auto")
	o.Transport.Routes.H3HelperRegion = "DE"
	p := aether.Profile{Label: "H3", Args: []string{"--masque", "--h3"}}
	got := ApplyForCore([]aether.Profile{p}, o, nil, "v2.5.1")
	if len(got) != 2 || got[0].Has("--handshake-via") || got[1].Value("--handshake-via") != "DE" {
		t.Fatalf("unexpected H3 inventory: %+v", got)
	}
	o.Transport.Routes.AntiDPI = "manual"
	got = ApplyForCore([]aether.Profile{p}, o, nil, "v2.5.1")
	if len(got) != 1 || got[0].Has("--handshake-via") {
		t.Fatal("manual policy added optional helper")
	}
}

// Prediction describes what the calibration says of a profile, for these tests.
func Prediction(r *Result, p aether.Profile) string {
	if r == nil {
		return ""
	}
	switch predict(*r, p) {
	case predictPass:
		return "hello passed calibration"
	case predictFail:
		return "hello failed calibration"
	}
	return ""
}
