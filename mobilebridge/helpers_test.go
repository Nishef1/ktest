package mobilebridge

import "github.com/Nishef1/ktest/internal/aether"

func nativeProfile(mode, method string, viaFast bool) (aether.Profile, error) {
	return nativeProfileWithPrivateDir(mode, method, viaFast, "")
}

func nativeAutoCandidates(viaCarrier bool) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECH(viaCarrier, "", "")
}

func nativeAutoCandidatesWithECH(viaCarrier bool, ech, ip string) ([]aether.Profile, error) {
	return nativeAutoCandidatesWithECHAndPrivateDir(viaCarrier, ech, ip, "")
}

func comparisonSNICandidates(profiles []aether.Profile, sni string) ([]aether.Profile, []string) {
	return comparisonSNICandidatesLimit(profiles, sni, 3)
}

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

func StartProxy(mode string) (string, error) {
	return StartProxyWithUpstream(mode, "")
}

func StartProxyWithUpstream(mode, upstream string) (report string, startErr error) {
	return startProxy(mode, upstream, nil, "")
}

func setViaAetherFirst(on bool) {
	nativeSettingsMu.Lock()
	viaAetherFirst = on
	nativeSettingsMu.Unlock()
}

func configureForTest(family, dns, region string, socks, http int) error {
	return ConfigureConnectionRouting(family, dns, "auto", "auto", "auto", region, false, socks, http, "", "", false, "", "", "", "", "", "", "")
}
