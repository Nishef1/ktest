//go:build !windows

package main

import (
	"context"

	"github.com/Nishef1/ktest/mobilebridge"
)

func ikev2Session(_ context.Context, _ mobilebridge.DesktopIKEv2, _ connectOptions, t *term) int {
	t.Line(toneFail, "IKEv2 servers need the VPN built into Windows or Android; this system is not supported.")
	return 1
}
