package mobilebridge

import (
	"context"

	"github.com/Nishef1/ktest/internal/aether"
)

// Sequential launchers share the enrollment result by outer identity. This
// avoids repeating MASQUE rejection probes or failed registration for each
// TLS variant. A new Connect always creates a fresh map. Parallel discovery
// does not use the map and retains its existing cold-identity lock.
func ensureNativeIdentity(ctx context.Context, o nativeOptions, paths aether.AndroidPaths, p aether.Profile) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	req := aether.IdentityRequirements(p)
	if len(req) == 0 || o.identityChecks == nil {
		return bootstrapAndroidWARP(ctx, o, paths, p)
	}
	key := req[0].Protocol + ":" + req[0].Name
	if err, checked := o.identityChecks[key]; checked {
		return err
	}
	// Only skip the redundant probe on the first attempt with verified history.
	// Do not cache the bypass: subsequent attempts still check the credential.
	if o.preferCachedIdentity {
		if m := gatewayMemoryFor(o, p); m != nil && m.fresh() {
			return nil
		}
	}
	err := bootstrapAndroidWARP(ctx, o, paths, p)
	// An expired phase is not evidence against a credential.
	if ctx.Err() == nil {
		o.identityChecks[key] = err
	}
	return err
}
