package mobilebridge

import (
	"sync/atomic"

	"github.com/Nishef1/ktest/internal/aether"
)

// 0 unknown (desktop/tests/older callers), 1 absent, 2 present. This is the
// physical carrier capability, NOT the requested tunneled destination family.
var outerIPv6 atomic.Int32

// SetOuterIPv6Available is called from Android's local LinkProperties snapshot.
// A missing snapshot must remain unknown, not force an IPv4-only assumption.
func SetOuterIPv6Available(known, available bool) {
	var state int32
	if known {
		state = 1
		if available {
			state = 2
		}
	}
	outerIPv6.Store(state)
}

func currentOuterIPv6() int32 { return outerIPv6.Load() }

func eligibleOuterProfiles(profiles []aether.Profile, state int32) []aether.Profile {
	if state != 1 {
		return profiles
	}
	out := make([]aether.Profile, 0, len(profiles))
	for _, p := range profiles {
		if !p.Has("-6") {
			out = append(out, p)
		}
	}
	return out
}
