package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/mobilebridge"
)

const (
	serverRetryMin = 2 * time.Second
	serverRetryMax = time.Minute
	hopProbeEvery  = time.Second
)

func defaultServerStore() string {
	path, err := settingsPath()
	if err != nil {
		return ""
	}
	return filepath.Dir(path)
}

func serverXray(base string) string {
	name := "xray"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(base, "cores", name)
}

func configureServers(o connectOptions) error {
	if o.serverStore == "" {
		return errors.New("no folder is available for your servers; set -server-store")
	}
	mobilebridge.OfferDesktopEdges(savedCDNEdges(networkSignature(context.Background()), "cloudflare"))
	return mobilebridge.ConfigureDesktop(mobilebridge.DesktopConfig{Binary: serverXray(o.base), AntiDPI: o.serverAntiDPI,
		Hop: func(ctx context.Context, mode, method string) (mobilebridge.DesktopHop, error) {
			return startHop(ctx, o, mode, method)
		}})
}

func hopOptions(o connectOptions, mode, method, listen string) (connectOptions, error) {
	hop := defaultConnectOptions(o.base)
	hop.serverStore = o.serverStore
	hop.hop, hop.noHTTP, hop.tun, hop.listen = true, true, false, listen
	hop.masqueSNI, hop.aetherHandshakeVia, hop.aetherNAT64 = o.masqueSNI, o.aetherHandshakeVia, o.aetherNAT64
	hop.aetherFingerprint, hop.aetherFragment, hop.aetherOpener = o.aetherFingerprint, o.aetherFragment, o.aetherOpener
	hop.aetherGoolExitLoc, hop.aetherRouteOptions, hop.psiphonCountry = o.aetherGoolExitLoc, o.aetherRouteOptions, o.psiphonCountry
	hop.warm = o.warm
	switch ConnectionMode(mode) {
	case ModeAether:
		hop.mode = ModeAether
		hop.aetherMethod = o.aetherMethod
		if method != "" && method != "auto" {
			hop.aetherMethod = method
		}
	case ModePsiphon, ModeTor:
		hop.mode = ConnectionMode(mode)
	default:
		return hop, fmt.Errorf("%s cannot be the first connection of a chain on this computer; use WARP, Psiphon, Tor or another server", mode)
	}
	return hop, validateConnectOptions(hop)
}

func startHop(ctx context.Context, o connectOptions, mode, method string) (mobilebridge.DesktopHop, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return mobilebridge.DesktopHop{}, err
	}
	address := listener.Addr().String()
	_ = listener.Close()
	hop, err := hopOptions(o, mode, method, address)
	if err != nil {
		return mobilebridge.DesktopHop{}, err
	}
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		connectSession(run, hop, nil, newTerm(io.Discard))
	}()
	stop := func() { cancel(); <-done }
	ticker := time.NewTicker(hopProbeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			stop()
			return mobilebridge.DesktopHop{}, fmt.Errorf("%s did not connect in time: %w", mode, ctx.Err())
		case <-done:
			cancel()
			return mobilebridge.DesktopHop{}, fmt.Errorf("%s could not start", mode)
		case <-ticker.C:
			if _, _, err := mobilebridge.VerifyDesktopServer(ctx, address); err == nil {
				return mobilebridge.DesktopHop{Address: address, Stop: stop, Done: done}, nil
			}
		}
	}
}

func startServer(ctx context.Context, o connectOptions, proxy *smartproxy.Proxy, t *term) (func() string, func()) {
	var mu sync.Mutex
	note := "starting"
	set := func(text string) {
		mu.Lock()
		note = text
		mu.Unlock()
	}
	status := func() string { mu.Lock(); defer mu.Unlock(); return note }
	if err := configureServers(o); err != nil {
		t.Line(toneFail, "%v", err)
		set(err.Error())
		return status, func() {}
	}
	run, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for delay := serverRetryMin; run.Err() == nil; {
			started := time.Now()
			err := carryServer(run, o, proxy, t, set)
			if run.Err() != nil {
				return
			}
			if time.Since(started) > serverRetryMax {
				delay = serverRetryMin
			}
			set(fmt.Sprintf("%v; trying again in %s", err, delay))
			t.Line(toneWarn, "%v", err)
			select {
			case <-run.Done():
				return
			case <-time.After(delay):
			}
			delay = min(delay*2, serverRetryMax)
		}
	}()
	return status, func() { cancel(); <-finished }
}

func carryServer(ctx context.Context, o connectOptions, proxy *smartproxy.Proxy, t *term, set func(string)) error {
	set("finding an address that answers")
	server, err := mobilebridge.StartDesktopServer(ctx, o.serverStore, o.server)
	if err != nil {
		return err
	}
	defer server.Stop()
	liveCarriers.add(server.Remote...)
	ip, region, err := mobilebridge.VerifyDesktopServer(ctx, server.Address)
	if err != nil {
		return fmt.Errorf("%s started but opens no website: %w", server.Name, err)
	}
	upstream := smartproxy.Upstream{Name: server.Name, Addr: server.Address, Exit: true, AIEligible: region != "" && region != "IR", TCPOnly: server.TCPOnly}
	if err := proxy.Add(upstream); err != nil {
		return err
	}
	defer proxy.Remove(upstream.Name)
	text := server.Name
	if ip != "" {
		text += " · " + ip + " (" + region + ")"
	}
	if server.TCPOnly {
		text += " · TCP only"
	}
	set(text)
	t.Line(toneOK, "%s", text)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-server.Done():
		if err := server.Err(); err != nil {
			return fmt.Errorf("%s stopped: %w", server.Name, err)
		}
		return fmt.Errorf("%s stopped", server.Name)
	}
}
