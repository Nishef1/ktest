package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/Nishef1/ktest/internal/packetdesync"
	"github.com/Nishef1/ktest/internal/systemtun"
	"github.com/Nishef1/ktest/internal/wgunblock"
)

func canUnblockWireGuard(mode ConnectionMode, tun bool) bool {
	return runtime.GOOS == "windows" && !tun && (mode == ModeFast || mode.isWindscribe()) && systemtun.IsAdmin()
}

func unblockWireGuard(ctx context.Context, base string, u *term) error {
	if runtime.GOOS != "windows" {
		return errors.New("opening the WireGuard of another app needs Windows")
	}
	if !systemtun.IsAdmin() {
		return errors.New("opening the WireGuard of another app needs Administrator")
	}
	driver := filepath.Join(base, "cores", "zapret2")
	if err := packetdesync.VerifyBundle(driver); err != nil {
		return err
	}
	u.Line(toneOK, "WireGuard helper is on: connect in the Windscribe app with WireGuard, port 443, 80, 123, 1194 or 65142")
	u.Note("Turn off anti-censorship or AmneziaWG in that app; no config or account is read")
	return wgunblock.Run(ctx, driver, filepath.Join(defaultServerStore(), "wireguard-unblock.json"), func(event string) {
		u.Line(toneInfo, "%s", event)
	})
}

func runUnblock(args []string) int {
	u := newTerm(os.Stdout)
	base := defaultBase()
	if len(args) > 0 {
		base = args[0]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := unblockWireGuard(ctx, base, u); err != nil {
		u.Line(toneFail, "%v", err)
		return 1
	}
	return 0
}
