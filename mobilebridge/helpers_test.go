package mobilebridge

import "github.com/Nishef1/ktest/internal/aether"

func nativeProfile(mode, method string, viaFast bool) (aether.Profile, error) {
	return nativeProfileWithPrivateDir(mode, method, viaFast, "")
}

// nativeAutoCandidates keeps independent WARP transports eligible, not just
// Psiphon/Tor substitutes. When a local carrier is available it adds separate
// H2 variants while retaining direct H3/WireGuard profiles.
func nativeAutoCandidates(viaCarrier bool) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECH(viaCarrier, "", "")
}

func nativeAutoCandidatesWithECH(viaCarrier bool, ech, ip string) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECHAndPrivateDir(viaCarrier, ech, ip, "")
}

func comparisonSNICandidates(profiles []aether.Profile, sni string) ([]aether.Profile, []string) {
	return comparisonSNICandidatesLimit(profiles, sni, 3)
}

// Select a bounded, diverse set of real H2 profiles. No ECH or other carrier
// obscures the comparison of the directly measured TLS combinations.
func nativeComparisonCandidates(profiles []aether.Profile) []aether.Profile {
	return nativeComparisonCandidatesLimit(profiles, 3)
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

func (a *automaticExit) snapshot() (string, string, string, string) {
	address, method, location, tlsSummary, _ := a.snapshotWithCandidates()
	return address, method, location, tlsSummary
}

// StartProxy starts the in-process SOCKS5 and HTTP listeners with the built-in
// plain and ClientHello splitting paths only.
func StartProxy(mode string) (string, error) {
	return StartProxyWithUpstream(mode, "")
}

// StartProxyWithUpstream adds a separately started local SOCKS5 transport.
// This adapts the existing CLI -exit-socks route; it does not create another core.
func StartProxyWithUpstream(mode, upstream string) (report string, startErr error) {
	return startProxy(mode, upstream, nil, "")
}

func setViaAetherFirst(on bool) {
	nativeSettingsMu.Lock()
	viaAetherFirst = on
	nativeSettingsMu.Unlock()
}

// configureForTest applies otherwise-default settings through the same entry
// point Android uses.
func configureForTest(family, dns, region string, socks, http int) error {
	return ConfigureConnectionRouting(family, dns, "auto", "auto", "auto", region, false, socks, http, "", "", false, "", "", "", "", "", "", "")
}
