package tlsshape

import (
	"sort"
	"strconv"
	"strings"

	"github.com/Nishef1/ktest/internal/aether"
)

func overMasque(p aether.Profile) bool {
	if p.Psiphon() || p.Has("--tor-only") || p.Has("--tor-reverse") || p.Has("--psiphon-reverse") {
		return false
	}
	return aether.UsesMASQUE(p.Transport())
}

// chosenSNI is the name the profiles carry: the user's single name, else the
// measured best of the user's list or of the built-in candidates, else the
// first of the user's list; "" leaves the core's default.
func chosenSNI(o Options, r *Result) string {
	if o.SNI != Auto && !strings.Contains(o.SNI, ",") {
		return o.SNI
	}
	if o.SNI != Auto {
		names, err := ParseSNIs(o.SNI)
		if err != nil {
			return ""
		}
		if r != nil {
			for _, name := range names {
				if r.SNI == name {
					return name
				}
			}
		}
		return names[0]
	}
	if r != nil && validName(r.SNI) {
		return r.SNI
	}
	return ""
}

// Apply gives Aether's MASQUE profiles the chosen server name, fragment range
// and fingerprint. With the fingerprint left to auto, every direct MASQUE
// HTTP/2 profile keeps the core's Chrome hello and gains an F&F twin with the
// measured best other fingerprint (Patterniha's semi-python when nothing was
// measured); WithExitNodes then gives the twin the tlshello-0-len mask, which
// is F&F exactly as Patterniha publishes it for MASQUE H2. ECH profiles keep
// their name: with ECH the visible name is the ECH key's, not --masque-sni.
func Apply(profiles []aether.Profile, o Options, r *Result) []aether.Profile {
	manifest, err := aether.AndroidBundleManifest()
	modern := err == nil && SupportsModernCore(manifest.Version)
	return applyWithPolicy(profiles, o, r, modern)
}

func ApplyForCore(profiles []aether.Profile, o Options, r *Result, version string) []aether.Profile {
	modern := SupportsModernCore(version)
	return applyWithPolicy(profiles, o, r, modern)
}

func applyWithPolicy(profiles []aether.Profile, o Options, r *Result, modern bool) []aether.Profile {
	if o.AutomaticShaping() {
		shaped := applyTransportOptions(applyProfiles(profiles, o, r, modern), o.Transport, modern)
		if modern && o.Transport.HandshakeVia == "" && o.Transport.Routes.H3HelperRegion != "" {
			shaped = withH3HelperCandidates(shaped, o.Transport.Routes.H3HelperRegion)
		}
		return shaped
	}
	off := o.Transport.Routes.AntiDPI == "off"
	if off || o.Fingerprint == Auto {
		o.Fingerprint = None
	}
	if off || o.SNI == Auto {
		o.SNI = DefaultSNI
	}
	if off || o.Fragment == Auto {
		o.Fragment = "off"
	}
	if off {
		o.Transport.HandshakeVia = ""
		o.Transport.Routes.TLSGroups = ""
		o.Transport.Routes.TLSKeyShares = ""
		o.Transport.Routes.TLSSigAlgs = ""
		o.Transport.Routes.TLSCompress = ""
	}
	if off || o.Transport.Routes.ECHMode == "" {
		o.Transport.Routes.ECHMode = "off"
		o.Transport.Routes.ECHDomain = ""
		o.Transport.Routes.ECHDNS = ""
	}
	if off || o.Transport.Opener == "" {
		o.Transport.Opener = ""
		if modern {
			o.Transport.Opener = "off"
		}
	}
	var selected []aether.Profile
	for _, p := range profiles {
		if p.Psiphon() || p.Has("--tor-only") {
			selected = append(selected, p)
			continue
		}
		if p.OwnedUpstream() || p.Has("--ech") {
			continue
		}
		p.Args = removeTLSFlags(p.Args, true, "--fragment-size", "--fragment-delay", "--noize", "--handshake-via", "--opener", "--masque-sni", "--tls-ciphers")
		p.Args = removeBooleanTLSFlag(p.Args, "--disable-grease")
		if modern {
			p.Args = append(p.Args, "--noize", "off")
		}
		selected = append(selected, p)
	}
	if o.Transport.Routes.ECHMode == "on" {
		o.SNI = Auto
	}
	return applyTransportOptions(applyProfiles(selected, o, nil, modern), o.Transport, modern)
}

func withH3HelperCandidates(profiles []aether.Profile, region string) []aether.Profile {
	if len(profiles) >= 64 {
		return profiles
	}
	var out []aether.Profile
	seen := map[string]bool{}
	remaining := 64 - len(profiles)
	for _, p := range profiles {
		out = append(out, p)
		method := p.Method()
		if remaining == 0 || seen[method] || p.ChainFlag() != "" || !overMasque(p) ||
			!strings.HasSuffix(p.Transport(), "-h3") || p.Has("-6") || p.Has("--upstream") ||
			p.Has("--ech") || p.Has("--handshake-via") {
			continue
		}
		if p.Transport() != "masque-h3" {
			continue
		}
		seen[method] = true
		q := p
		q.Label += " · handshake helper " + region
		q.Args = append(append([]string(nil), p.Args...), "--handshake-via", region)
		out = append(out, q)
		remaining--
	}
	return out
}

func supportsMultiSNI(version string) bool { return SupportsModernCore(version) }

func SupportsModernCore(version string) bool {
	parts := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if len(parts) != 3 {
		return false
	}
	major, errMajor := strconv.Atoi(parts[0])
	minor, errMinor := strconv.Atoi(parts[1])
	_, errPatch := strconv.Atoi(parts[2])
	return errMajor == nil && errMinor == nil && errPatch == nil && (major > 2 || major == 2 && minor >= 5)
}

func applyTransportOptions(profiles []aether.Profile, o aether.TransportOptions, modern bool) []aether.Profile {
	if o == (aether.TransportOptions{}) && !modern {
		return profiles
	}
	out := make([]aether.Profile, 0, len(profiles))
	for _, p := range profiles {
		masque := overMasque(p)
		h3 := masque && strings.HasSuffix(p.Transport(), "-h3")
		h2 := masque && strings.HasSuffix(p.Transport(), "-h2")
		if masque && o.Routes.ECHMode == "off" && p.Has("--ech") {
			continue
		}
		if masque && o.Routes.ECHMode == "on" {
			if p.Has("--ech") {
				continue
			}
			p.Args = append(removeTLSFlags(p.Args, false, "--masque-sni", "--ech", "--ech-dns", "--ech-domain"), "--ech", "auto")
			if o.Routes.ECHDomain != "" {
				p.Args = append(p.Args, "--ech-domain", o.Routes.ECHDomain)
			}
			if o.Routes.ECHDNS != "" {
				p.Args = append(p.Args, "--ech-dns", o.Routes.ECHDNS)
			}
		}
		if masque {
			for _, option := range []struct{ flag, value string }{
				{"--tls-groups", o.Routes.TLSGroups}, {"--tls-key-shares", o.Routes.TLSKeyShares},
				{"--tls-sigalgs", o.Routes.TLSSigAlgs}, {"--tls-cert-compression", o.Routes.TLSCompress},
			} {
				if option.value != "" {
					p.Args = append(removeTLSFlags(p.Args, false, option.flag), option.flag, option.value)
				}
			}
			if o.Routes.TLSVerify == "on" && !p.Has("--tls-verify") {
				p.Args = append(p.Args, "--tls-verify")
			}
		}
		if h2 && o.Routes.H2Upstream != "" {
			p.Args = append(removeTLSFlags(p.Args, false, "--upstream"), "--upstream", o.Routes.H2Upstream)
		}
		gool := p.Transport() == "gool-h2" || p.Transport() == "gool-h3"
		// --handshake-via is masque-h3 only (QUIC connection migration);
		// gool-h3/mim-h3 profiles must not receive it.
		handshake := p.Transport() == "masque-h3" && p.ChainFlag() == "" && o.HandshakeVia != ""
		nat64 := gool && o.NAT64 != ""
		country, peerFlag, peer := o.Routes.ForTransport(p.Transport())
		if gool {
			country = o.GoolExitLoc
		}
		exitLoc := p.ChainFlag() == "" && country != ""
		// On Aether v2.5+ in automatic mode, explicitly enable the STUN opener
		// for HTTP/3 transports unless the user or profile already chose one.
		openerFlag := o.Opener
		if modern && h3 && openerFlag == "" && o.Routes.AntiDPI == "" && !p.Has("--opener") {
			openerFlag = "stun"
		}
		opener := h3 && openerFlag != ""
		mtu := o.Routes.MTUForTransport(p.Transport())
		if !modern && (handshake || nat64 || opener || mtu != "" || (gool && exitLoc)) {
			continue
		}
		if handshake && (p.Has("-6") || p.Has("--upstream")) {
			continue
		}
		if handshake {
			p.Args = append(removeTLSFlags(p.Args, false, "--handshake-via"), "--handshake-via", o.HandshakeVia)
		}
		if nat64 {
			p.Args = append(removeTLSFlags(p.Args, false, "--nat64"), "--nat64", o.NAT64)
		}
		if exitLoc {
			p.Args = append(removeTLSFlags(p.Args, false, "--exit-loc"), "--exit-loc", country)
			if o.Routes.ExitSeconds != "" {
				p.Args = append(removeTLSFlags(p.Args, false, "--exit-loc-secs"), "--exit-loc-secs", o.Routes.ExitSeconds)
			}
		}
		if peer != "" {
			if !gool && !aether.PeerMatchesFamily(p, peer) {
				continue
			}
			p.Args = append(removeTLSFlags(p.Args, false, peerFlag, "--h2-peer"), peerFlag, peer)
		}
		if opener {
			p.Args = append(removeTLSFlags(p.Args, false, "--opener"), "--opener", openerFlag)
		}
		if mtu != "" {
			p.MTU = mtu
			p.Label += " · outer MTU " + mtu
		}
		out = append(out, p)
	}
	return out
}

func orderedSNIs(o Options, r *Result) []string {
	names := SNICandidates
	if o.SNI != Auto {
		var err error
		names, err = ParseSNIs(o.SNI)
		if err != nil {
			return nil
		}
	}
	first := chosenSNI(o, r)
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == first {
			out = append(out, name)
			break
		}
	}
	for _, name := range names {
		if name != first || len(out) == 0 {
			out = append(out, name)
		}
	}
	if len(out) > 12 { // core multi-SNI accepts at most 12 names
		out = out[:12]
	}
	return out
}

func applyProfiles(profiles []aether.Profile, o Options, r *Result, multiSNI bool) []aether.Profile {
	if o.Transport.Routes.CustomTLS() {
		r = nil
	}
	fixed, _ := FingerprintByName(o.Fingerprint)
	var out []aether.Profile
	seen := map[string]bool{}
	emit := func(p aether.Profile) {
		key := strings.Join(p.Args, "\x00") + "\x00mtu=" + p.MTU
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	for _, p := range profiles {
		if winner, ok := Winner(resultForProfile(r, p), o); ok {
			if q, ok := measuredProfile(p, winner); ok {
				emit(q)
			}
		}
	}
	for _, p := range profiles {
		if !overMasque(p) {
			emit(p)
			continue
		}
		measured := resultForProfile(r, p)
		sni := chosenSNI(o, measured)
		alt := SemiPython
		if measured != nil && measured.AltFingerprint != "" {
			alt = measured.AltFingerprint
		}
		altFP, _ := FingerprintByName(alt)
		q := p
		q.Args = append([]string(nil), p.Args...)
		// ECH controls the visible outer name. A fixed SNI must not be
		// silently replaced by an ECH fallback of the same MASQUE method.
		if q.Has("--ech") && o.SNI != Auto {
			continue
		}
		if multiSNI && !q.Has("--ech") && (o.SNI != Auto || !q.Has("--masque-sni")) {
			sni = strings.Join(orderedSNIs(o, measured), ",")
			if sni != "" {
				q.Args = removeTLSFlags(q.Args, false, "--masque-sni")
				q.Args = append(q.Args, "--masque-sni", sni)
			}
		} else if o.SNI != Auto && sni != "" {
			q.Args = removeTLSFlags(q.Args, false, "--masque-sni")
			q.Args = append(q.Args, "--masque-sni", sni)
		} else if sni != "" && sni != DefaultSNI && !q.Has("--ech") && !q.Has("--masque-sni") {
			q.Args = append(q.Args, "--masque-sni", sni)
		}
		// Manual choices replace existing ranges, including inline flags and
		// explicit no-fragment. H3 has no TCP ClientHello to split.
		if o.Fragment != Auto {
			q.Args = removeTLSFlags(q.Args, true, "--fragment-size", "--fragment-delay")
			if strings.HasSuffix(q.Transport(), "-h2") && o.Fragment != "off" {
				if size, delay, err := ParseFragment(o.Fragment); err == nil {
					q.Args = append(q.Args, "--fragment", "--fragment-size", size.String(), "--fragment-delay", delay.String())
				}
			}
		} else if q.Has("--fragment") && !q.Has("--fragment-size") && !q.Has("--fragment-delay") &&
			measured != nil && measured.Fragment != DefaultFragment {
			if size, delay, err := ParseFragment(measured.Fragment); err == nil {
				q.Args = append(q.Args, "--fragment-size", size.String(), "--fragment-delay", delay.String())
			}
		}
		if o.Fingerprint != Auto {
			q.Args = removeTLSFlags(q.Args, false, "--tls-ciphers")
			q.Args = removeBooleanTLSFlag(q.Args, "--disable-grease")
			q.Args = append(q.Args, fixed.Args()...)
			emit(q)
			continue
		}
		if q.Has("--tls-ciphers") {
			emit(q)
			continue
		}
		if q.Transport() != "masque-h2" || q.Has("--ech") || q.Has("--upstream") {
			emit(q)
			continue
		}
		twin := q
		twin.Label += ", F&F " + altFP.Name
		twin.Args = append(append([]string(nil), q.Args...), altFP.Args()...)
		// The network answered the twin and not Chrome: try the twin first.
		if r != nil && predict(*r, q) == predictFail && predict(*r, twin) == predictPass {
			emit(twin)
			emit(q)
		} else {
			emit(q)
			emit(twin)
		}
	}
	if !multiSNI && o.SNI != Auto && strings.Contains(o.SNI, ",") {
		primary := append([]aether.Profile(nil), out...)
		families := map[string]bool{}
		for _, p := range primary {
			if !overMasque(p) || p.Has("--ech") {
				continue
			}
			family := p.Transport() + "|" + p.Method()
			if p.Has("-6") {
				family += "|6"
			}
			if families[family] {
				continue
			}
			families[family] = true
			for _, name := range orderedSNIs(o, resultForProfile(r, p)) {
				if name == p.Value("--masque-sni") {
					continue
				}
				q := p
				q.Label += ", SNI " + name
				q.Args = removeTLSFlags(p.Args, false, "--masque-sni")
				q.Args = append(q.Args, "--masque-sni", name)
				emit(q)
			}
		}
	}
	return out
}

// removeTLSFlags understands both --flag=value and --flag value.
func removeTLSFlags(args []string, fragmentation bool, valueFlags ...string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		name, _, inline := strings.Cut(args[i], "=")
		if fragmentation && (name == "--fragment" || name == "--no-fragment") {
			continue
		}
		remove := false
		for _, flag := range valueFlags {
			remove = remove || name == flag
		}
		if remove {
			if !inline && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func removeBooleanTLSFlag(args []string, flag string) []string {
	var out []string
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name != flag {
			out = append(out, arg)
		}
	}
	return out
}

const (
	predictUnknown = iota
	predictPass
	predictFail
)

// shapeOf is the measured shape a profile's MASQUE hello would have, or false
// when the calibration does not model it (HTTP/3, ECH, KTest's own carrier).
func shapeOf(p aether.Profile) (Shape, bool) {
	switch p.Transport() {
	case "masque-h2", "gool-h2", "mim-h2":
	default:
		return Shape{}, false
	}
	if p.Has("--tls-groups") || p.Has("--tls-key-shares") || p.Has("--tls-sigalgs") || p.Has("--tls-cert-compression") || p.Has("--tls-verify") || !overMasque(p) || p.Has("--ech") || p.LocalCarrier() || (p.Has("--upstream") && p.ExitNode() == "") {
		return Shape{}, false
	}
	s := Shape{SNI: DefaultSNI, Fingerprint: fingerprintOfArgs(p.Value("--tls-ciphers")), Fragment: NoFragment}
	if v := p.Value("--masque-sni"); v != "" {
		if strings.Contains(v, ",") {
			return Shape{}, false
		}
		s.SNI = v
	}
	switch {
	case p.ExitNode() != "":
		s.Fragment = p.ExitNode()
	case p.Has("--fragment"):
		size, delay := p.Value("--fragment-size"), p.Value("--fragment-delay")
		def := strings.Split(DefaultFragment, "/")
		if size == "" {
			size = def[0]
		}
		if delay == "" {
			delay = def[1]
		}
		s.Fragment = size + "/" + delay
	}
	return s, true
}

func predict(r Result, p aether.Profile) int {
	result := resultForProfile(&r, p)
	if result == nil {
		return predictUnknown
	}
	s, ok := shapeOf(p)
	if !ok {
		return predictUnknown
	}
	t, ok := result.Lookup(s)
	switch {
	case !ok || t.Attempts == 0:
		return predictUnknown
	case t.OK > 0:
		return predictPass
	}
	return predictFail
}

// Order puts the profiles whose hello this network answered first, those it
// did not last, and keeps every other order. Per-network measurements of real
// tunnels are applied after this and override it.
func Order(profiles []aether.Profile, r *Result) []aether.Profile {
	if r == nil || !r.Reached() {
		return profiles
	}
	out := append([]aether.Profile(nil), profiles...)
	rank := func(p aether.Profile) int {
		switch predict(*r, p) {
		case predictPass:
			return 0
		case predictFail:
			return 2
		}
		return 1
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := rank(out[i]), rank(out[j])
		if a != b {
			return a < b
		}
		if a == 0 {
			si, _ := shapeOf(out[i])
			sj, _ := shapeOf(out[j])
			ti, _ := resultForProfile(r, out[i]).Lookup(si)
			tj, _ := resultForProfile(r, out[j]).Lookup(sj)
			return betterTrial(ti, tj)
		}
		return false
	})
	return out
}

// Prediction describes what the calibration says of a profile, for display.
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
