package mobilebridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/byedpi"
	"github.com/Nishef1/ktest/internal/coreprocess"
	"github.com/Nishef1/ktest/internal/revive"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/tlsshape"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

// serverlessErrorTail bounds native stderr and redacts local app directories.
// It deliberately does not retain stdout, DNS queries or traffic payloads.
type serverlessErrorTail struct {
	mu   sync.Mutex
	data []byte
}

func (w *serverlessErrorTail) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.data = append(w.data, p...)
	if len(w.data) > 2048 {
		w.data = append([]byte(nil), w.data[len(w.data)-2048:]...)
	}
	return len(p), nil
}

func (w *serverlessErrorTail) summary(nativeDir, privateDir string) string {
	w.mu.Lock()
	message := string(w.data)
	w.mu.Unlock()
	message = strings.ReplaceAll(message, privateDir, "[app-private]")
	message = strings.ReplaceAll(message, nativeDir, "[apk-native]")
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 320 {
		message = message[len(message)-320:]
	}
	return message
}

// A listening TCP socket is not enough: confirm the Xray mixed inbound
// actually speaks SOCKS5 before declaring local proxy readiness.
func serverlessSOCKSReady(ctx context.Context, address string) bool {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return false
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var reply [2]byte
	_, err = io.ReadFull(conn, reply[:])
	return err == nil && reply == [2]byte{5, 0}
}

// serverlessSOCKSUDPReady checks the local SOCKS5 UDP ASSOCIATE contract
// without generating Internet traffic. A SOCKS greeting alone does not prove
// that the packet path needed by DNS/QUIC is available.
func serverlessSOCKSUDPReady(ctx context.Context, address string) bool {
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return false
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		return false
	}
	// Request an association only; no destination datagram is ever sent.
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return false
	}
	var response [4]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil ||
		response[0] != 5 || response[1] != 0 || response[2] != 0 {
		return false
	}
	// SOCKS5 replies can contain IPv4, IPv6 or domain-format bind addresses.
	size := 0
	switch response[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil || length[0] == 0 {
			return false
		}
		size = int(length[0])
	default:
		return false
	}
	remaining := make([]byte, size+2)
	if _, err := io.ReadFull(conn, remaining); err != nil {
		return false
	}
	// A zero port is not a usable UDP relay.
	return remaining[size] != 0 || remaining[size+1] != 0
}

// launchAndroidServerless runs a pinned upstream v68 configuration behind
// loopback, without system routes or an imported user-controlled profile.
// Its original DNS/fragment/OOB policy belongs to Xray and uses the ISP IP.
func launchAndroidServerless(ctx context.Context, nativeDir, privateDir, variant string, family ...string) (*localCoreSet, error) {
	binary, err := xraycfg.AndroidBinary(nativeDir, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	assets := filepath.Join(privateDir, "xray-serverless-assets")
	if err := xraycfg.VerifyAndroidServerlessAssets(assets); err != nil {
		return nil, fmt.Errorf("Serverless geo assets: %w", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	selectedFamily := "both"
	if len(family) > 0 {
		selectedFamily = family[0]
	}
	payload, err := revive.SelectPinnedProfileForFamily(variant, port, selectedFamily)
	if err != nil {
		return nil, fmt.Errorf("Serverless profile: %w", err)
	}
	if custom := currentDNSOverride(); custom != "" {
		payload, err = revive.WithManualDNS(payload, custom)
		if err != nil {
			return nil, fmt.Errorf("Serverless manual DNS: %w", err)
		}
	}
	fragment := currentAetherTLS().Fragment
	if fragment != tlsshape.Auto && variant != "OOB" {
		var size, delay tlsshape.Range
		if fragment != "off" {
			size, delay, err = tlsshape.ParseFragment(fragment)
			if err != nil {
				return nil, err
			}
		}
		payload, err = revive.WithManualFragment(payload, variant, size.String(), delay.String(), fragment == "off")
		if err != nil {
			return nil, err
		}
	}
	stateDir := filepath.Join(privateDir, "xray-serverless")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, fmt.Errorf("Serverless private configuration: %w", err)
	}
	file, err := os.CreateTemp(stateDir, "profile-*.json")
	if err != nil {
		return nil, err
	}
	path := file.Name()
	if err := file.Chmod(0600); err != nil {
		file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	// Validate the exact generated configuration before reporting a live core.
	checkCtx, checkCancel := context.WithTimeout(ctx, 10*time.Second)
	check := coreprocess.Command(checkCtx, binary, "run", "-test", "-c", path)
	check.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
	checkTail := &serverlessErrorTail{}
	check.Stdout, check.Stderr = io.Discard, checkTail
	checkErr := coreprocess.Run(check)
	checkCancel()
	if checkErr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("Serverless config rejected: %w (%s)", checkErr, checkTail.summary(nativeDir, privateDir))
	}
	runCtx, cancel := context.WithCancel(context.Background())
	core := &nativeCore{address: address, method: "Serverless " + variant, tlsSummary: "Xray " + variant + " · " + serverlessFragmentSummary(variant, fragment), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(core.done)
		defer os.Remove(path)
		stderr := &serverlessErrorTail{}
		cmd := coreprocess.Command(runCtx, binary, "run", "-c", path)
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assets)
		cmd.Stdout, cmd.Stderr = io.Discard, stderr
		runErr := coreprocess.Run(cmd)
		if runErr != nil && runCtx.Err() == nil {
			if detail := stderr.summary(nativeDir, privateDir); detail != "" {
				core.err = fmt.Errorf("Serverless Xray: %w (%s)", runErr, detail)
			} else {
				core.err = fmt.Errorf("Serverless Xray: %w", runErr)
			}
		} else {
			core.err = runErr
		}
	}()
	readyCtx, finish := context.WithTimeout(ctx, 8*time.Second)
	ready := byedpi.WaitReady(readyCtx, core.done, address)
	if ready {
		ready = serverlessSOCKSReady(readyCtx, address) &&
			serverlessSOCKSUDPReady(readyCtx, address)
	}
	finish()
	if !ready || ctx.Err() != nil {
		var failure error
		select {
		case <-core.done:
			failure = core.err
		default:
		}
		core.stop()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if failure != nil {
			return nil, failure
		}
		return nil, errors.New("Serverless Xray did not establish usable local SOCKS5 CONNECT and UDP ASSOCIATE; verify the pinned native core and profile")
	}
	return &localCoreSet{
		cores:            []*nativeCore{core},
		serverlessConfig: payload,
		upstreams: []smartproxy.Upstream{{
			Name: core.method, Addr: core.address, LocalBypass: true,
			// Xray has its own validated DNS chain; give it the requested name.
			LocalDNS: false,
		}},
	}, nil
}

func serverlessFragmentSummary(variant, fragment string) string {
	if variant == "OOB" {
		return "pinned OOB; manual TLS fragment not applicable"
	}
	if fragment == tlsshape.Auto {
		return "pinned fragmentation"
	}
	return "TLS fragment " + fragment
}
