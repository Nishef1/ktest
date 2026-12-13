package mobilebridge

import (
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

// Both exits share only outer WARP evidence, never Psiphon readiness.
// Keep separate exact chain evidence scoped by region, settings and core.
func sharedOuterHistoryKey(o nativeOptions) string {
	o.carrier = ""
	o.ensureCarrier = nil
	key := nativeTLSHistoryKey(o)
	if key == "" {
		return ""
	}
	return key + "|outer-v1"
}

func chainHistoryKey(o nativeOptions) string {
	key := sharedOuterHistoryKey(o)
	if key == "" {
		return ""
	}
	return key + "|chain-v1|" + currentPsiphonRegion()
}

// Canonicalize labels and scan policy, but preserve actual TLS/family/mask
// options. An external Fast carrier is normalized to the local placeholder.
// Cached commands are never executed.
func memoryProfile(p aether.Profile, fast, outer bool) aether.Profile {
	q := aether.Profile{Label: "verified-native-route", MTU: p.MTU}
	for i := 0; i < len(p.Args); i++ {
		arg := p.Args[i]
		name, _, inline := strings.Cut(arg, "=")
		switch name {
		case "--scan", "--startup-secs":
			if !inline {
				i++
			}
			continue
		case "--turbo", "--balanced", "--thorough", "--verified", "--ironclad", "--no-fragment":
			continue
		case "--psiphon":
			if outer {
				continue
			}
		}
		q.Args = append(q.Args, arg)
	}
	if fast && !p.Has("--upstream") {
		q.Args = append(q.Args, "--upstream", aether.LocalCarrierURL)
	}
	return q
}

func preferSharedOuterProfiles(profiles []aether.Profile, dir, key string) []aether.Profile {
	hint, ok := freshNativeHint(dir, key)
	if !ok {
		return profiles
	}
	for i, p := range profiles {
		if tlsshape.HistoryKey(memoryProfile(p, false, true)) == hint.ID {
			out := append([]aether.Profile(nil), profiles...)
			copy(out[1:i+1], out[:i])
			out[0] = p
			return out
		}
	}
	return profiles
}

// Preserve all effective transport and TLS options, including explicit
// no-fragment, while normalizing only the startup scan policy.
func measuredNativeProfile(p aether.Profile) aether.Profile {
	q := aether.Profile{Label: p.Label, MTU: p.MTU}
	for i := 0; i < len(p.Args); i++ {
		name, _, inline := strings.Cut(p.Args[i], "=")
		switch name {
		case "--scan", "--startup-secs":
			if !inline {
				i++
			}
			continue
		case "--turbo", "--balanced", "--thorough", "--verified", "--ironclad":
			continue
		}
		q.Args = append(q.Args, p.Args[i])
	}
	return q
}

// A comparison measures an actual profile, not its scan duration. Match the
// same canonical profile across quick/full variants without bypassing selection.
func restoreMeasuredSNICandidate(profiles []aether.Profile, dir, key, sni string) []aether.Profile {
	if !strings.Contains(sni, ",") || key == "" {
		return profiles
	}
	hint, ok := freshNativeHint(dir, key+"|measured-v1")
	if !ok {
		return profiles
	}
	live, liveKnown := freshNativeHint(dir, key)
	liveKnown = liveKnown && !compatibleLiveTime(profiles, dir, key).IsZero()
	candidates, _ := comparisonSNICandidatesLimit(profiles, sni, 8)
	for _, p := range candidates {
		if tlsshape.HistoryKey(measuredNativeProfile(p)) != hint.ID {
			continue
		}
		if liveKnown && live.Checked.After(hint.Checked) &&
			live.ID != tlsshape.HistoryKey(p) && live.ID != tlsshape.HistoryKey(aether.QuickScanProfile(p)) {
			return profiles
		}
		return append([]aether.Profile{p}, profiles...)
	}
	return profiles
}

func restoreMeasuredAxisCandidate(profiles []aether.Profile, dir, key, method string, o tlsshape.Options) []aether.Profile {
	if key == "" {
		return profiles
	}
	methods := []string{method}
	if method == "" || method == "auto" {
		methods = []string{"masque-h2", "masque-h3", "gool-h2", "gool-h3", "mim-h2", "mim-h3"}
	}
	original := append([]aether.Profile(nil), profiles...)
	seen := map[string]bool{}
	for _, p := range profiles {
		seen[tlsshape.HistoryKey(measuredNativeProfile(p))] = true
	}
	for _, method := range methods {
		hint, ok := freshNativeHint(dir, nativeMeasuredKey(key, method))
		if !ok || seen[hint.ID] {
			continue
		}
		for _, p := range original {
			if p.Method() != method {
				continue
			}
			for _, axis := range []string{"sni", "fingerprint", "fragment", "opener", "nat64", "mtu"} {
				for _, q := range axisVariants(p, o, axis) {
					id := tlsshape.HistoryKey(measuredNativeProfile(q))
					if id == hint.ID && !seen[id] {
						profiles = append(profiles, q)
						seen[id] = true
					}
				}
			}
		}
	}
	return profiles
}

func measuredMTUCandidates(p aether.Profile) []aether.Profile {
	if p.MTU != "" || (p.Method() != "masque-h2" && p.Method() != "gool-h2") {
		return nil
	}
	out := make([]aether.Profile, 0, 2)
	for _, mtu := range []string{"1360", "1280"} {
		q := p
		q.MTU = mtu
		q.Label += " · tunnel MTU " + mtu
		out = append(out, q)
	}
	return out
}

func restoreMeasuredMTUCandidate(profiles []aether.Profile, dir, key, method, sni string) []aether.Profile {
	if key == "" {
		return profiles
	}
	if method == "" || method == "auto" {
		method = "masque-h2"
	}
	hint, measured := freshNativeHint(dir, nativeMeasuredKey(key, method))
	live, liveKnown := freshNativeHint(dir, key)
	if !measured && !liveKnown {
		return profiles
	}
	candidates := append([]aether.Profile(nil), profiles...)
	if method == "masque-h2" && strings.Contains(sni, ",") {
		pinned, _ := comparisonSNICandidatesLimit(profiles, sni, 8)
		candidates = append(candidates, pinned...)
	}
	seen := make(map[string]bool, len(profiles))
	for _, p := range profiles {
		seen[tlsshape.HistoryKey(p)] = true
	}
	for _, p := range candidates {
		if p.Method() != method {
			continue
		}
		for _, q := range measuredMTUCandidates(p) {
			id := tlsshape.HistoryKey(q)
			matchMeasured := measured && tlsshape.HistoryKey(measuredNativeProfile(q)) == hint.ID
			matchLive := liveKnown && (id == live.ID || tlsshape.HistoryKey(aether.QuickScanProfile(q)) == live.ID)
			if (matchMeasured || matchLive) && !seen[id] {
				profiles = append(profiles, q)
				seen[id] = true
			}
		}
	}
	return profiles
}

func nativeMeasuredKey(key, method string) string {
	if key == "" {
		return ""
	}
	if method == "masque-h2" {
		return key + "|measured-v1"
	}
	if method == "" {
		method = "auto"
	}
	return key + "|measured-v1|" + method
}

func measuredNativeIndex(profiles []aether.Profile, dir, key, method string) int {
	return measuredNativeIndexAfter(profiles, dir, key, method, time.Time{})
}

func compatibleLiveTime(profiles []aether.Profile, dir, key string) time.Time {
	if live, ok := freshNativeHint(dir, key); ok {
		for _, p := range profiles {
			if tlsshape.HistoryKey(p) == live.ID {
				return live.Checked
			}
		}
	}
	return time.Time{}
}

func measuredNativeIndexAfter(profiles []aether.Profile, dir, key, method string, lastVerified time.Time) int {
	if key == "" {
		return -1
	}
	if method == "" {
		method = "auto"
	}
	keys := []string{nativeMeasuredKey(key, method)}
	if method == "auto" {
		keys = append(keys, nativeMeasuredKey(key, "masque-h2"))
	} else {
		keys = append(keys, nativeMeasuredKey(key, "auto"))
	}
	liveChecked := compatibleLiveTime(profiles, dir, key)
	for _, measuredKey := range keys {
		hint, ok := freshNativeHint(dir, measuredKey)
		if !ok || lastVerified.After(hint.Checked) || liveChecked.After(hint.Checked) {
			continue
		}
		for i, p := range profiles {
			if tlsshape.HistoryKey(measuredNativeProfile(p)) == hint.ID {
				return i
			}
		}
	}
	return -1
}

func preferMeasuredNative(profiles []aether.Profile, dir, key string) []aether.Profile {
	return preferMeasuredNativeForMethod(profiles, dir, key, "masque-h2")
}

func preferMeasuredNativeForMethod(profiles []aether.Profile, dir, key, method string) []aether.Profile {
	i := measuredNativeIndex(profiles, dir, key, method)
	if i <= 0 {
		return profiles
	}
	out := append([]aether.Profile(nil), profiles...)
	copy(out[1:i+1], out[:i])
	out[0] = profiles[i]
	return out
}

func preferRememberedChain(attempts []ladderAttempt, dir, outerKey, chainKey string) []ladderAttempt {
	for _, entry := range []struct {
		key   string
		outer bool
	}{{chainKey, false}, {outerKey, true}} {
		hint, ok := freshNativeHint(dir, entry.key)
		if !ok {
			continue
		}
		for i, a := range attempts {
			if a.profile.ChainFlag() != "--psiphon" {
				continue
			}
			if tlsshape.HistoryKey(memoryProfile(a.profile, a.carrier != "", entry.outer)) == hint.ID {
				out := append([]ladderAttempt(nil), attempts...)
				copy(out[1:i+1], out[:i])
				out[0] = a
				return out
			}
		}
	}
	return attempts
}
