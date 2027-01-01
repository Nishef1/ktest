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
	"github.com/Nishef1/ktest/internal/corelog"
	"github.com/Nishef1/ktest/internal/coreprocess"
	"github.com/Nishef1/ktest/internal/packetdesync"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/tlsshape"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

// tailBuffer captures the last limit bytes of a core's stderr so startup
// failures report the real reason instead of discarding output silently.
type tailBuffer struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

func newTailBuffer(limit int) *tailBuffer { return &tailBuffer{limit: limit} }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.limit {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.limit:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// attachAndroidXray adds ONE official, local-only Xray TLS-fragmentation path.
// The separate Xray TUN/HEV adapter forwards packets; Go still decides DNS,
// trusted CA fronting, route racing, foreign exits and UDP leak prevention.
// A failing optional Xray core must not disable already working ByeDPI paths.
func attachAndroidXray(ctx context.Context, set *localCoreSet, nativeDir, privateDir string) error {
	shape := currentAetherTLS()
	if shape.Transport.Routes.AntiDPI == "off" {
		if shape.Fragment == "off" {
			return nil
		}
		return attachAndroidXrayProfile(ctx, set, nativeDir, privateDir, "", shape.Fragment)
	}
	spoof := shape.Transport.Routes.SNISpoofDomain
	if spoof != "" {
		return attachDecoyPaths(ctx, set, nativeDir, privateDir, spoof)
	}
	decoys := &localCoreSet{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := attachDecoyPaths(ctx, decoys, nativeDir, privateDir, xraycfg.DefaultSNISpoofDomain); err != nil {
			decoys.stop()
			decoys = &localCoreSet{}
		}
	}()
	var err error
	if shape.Fragment != "off" {
		err = attachAndroidXrayProfile(ctx, set, nativeDir, privateDir, "", shape.Fragment)
	}
	<-done
	set.cores = append(set.cores, decoys.cores...)
	set.upstreams = append(set.upstreams, decoys.upstreams...)
	if len(set.upstreams) > 0 {
		return nil
	}
	return err
}

func attachDecoyPaths(ctx context.Context, set *localCoreSet, nativeDir, privateDir, domain string) error {
	if err := attachAndroidXrayProfile(ctx, set, nativeDir, privateDir, domain, ""); err != nil {
		return err
	}
	set.upstreams = append(set.upstreams, decoyWithNewerRecord(set.upstreams[len(set.upstreams)-1]))
	return nil
}

func decoyWithNewerRecord(helper smartproxy.Upstream) smartproxy.Upstream {
	helper.Name += " + newer record version"
	helper.Family = smartproxy.FamilyFake
	helper.Rank = 2
	helper.Send = smartproxy.SendNewerRecord
	return helper
}

func launchAndroidSNISpoof(ctx context.Context, nativeDir, privateDir, domain string) (*localCoreSet, error) {
	if _, err := xraycfg.SNISpoofConfig(1, domain); err != nil {
		return nil, err
	}
	set := &localCoreSet{}
	if err := attachAndroidXrayProfile(ctx, set, nativeDir, privateDir, domain, ""); err != nil {
		set.stop()
		return nil, err
	}
	return set, nil
}

func attachAndroidXrayProfile(ctx context.Context, set *localCoreSet, nativeDir, privateDir, spoof, fragment string) error {
	if set == nil || !filepath.IsAbs(privateDir) || privateDir == string(filepath.Separator) {
		return errors.New("Xray needs a real absolute Android private directory")
	}
	if spoof != "" && runtime.GOOS == "linux" && !packetdesync.ZeroCopySupported() {
		return errors.New("SNI Spoof (Decoy222) requires Android/Linux kernel 4.19 or newer")
	}
	bin, err := xraycfg.AndroidBinary(nativeDir, runtime.GOARCH)
	if err != nil {
		return err
	}
	stateDir := filepath.Join(privateDir, "xray")
	if err = os.MkdirAll(stateDir, 0700); err != nil {
		return fmt.Errorf("Xray private configuration: %w", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	method := "Xray TLS fragment"
	var payload []byte
	if spoof != "" {
		payload, err = xraycfg.SNISpoofConfig(port, spoof)
		method = "Xray SNI helper"
	} else if fragment == tlsshape.Auto {
		payload, err = xraycfg.ClientConfig(port)
	} else {
		size, delay, parseErr := tlsshape.ParseFragment(fragment)
		if parseErr != nil {
			return parseErr
		}
		payload, err = xraycfg.ClientConfigWithFragment(port, size.String(), delay.String())
	}
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(stateDir, "local-*.json")
	if err != nil {
		return err
	}
	configPath := file.Name()
	if err := file.Chmod(0600); err != nil {
		file.Close()
		_ = os.Remove(configPath)
		return err
	}
	if _, err := file.Write(payload); err != nil {
		file.Close()
		_ = os.Remove(configPath)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(configPath)
		return err
	}
	if spoof != "" {
		checkCtx, cancelCheck := context.WithTimeout(ctx, 5*time.Second)
		check := coreprocess.Command(checkCtx, bin, "run", "-test", "-c", configPath)
		checkErrBuf := newTailBuffer(1024)
		check.Stdout, check.Stderr = io.Discard, checkErrBuf
		checkErr := coreprocess.Run(check)
		cancelCheck()
		if checkErr != nil {
			_ = os.Remove(configPath)
			if detail := checkErrBuf.String(); detail != "" {
				return fmt.Errorf("packaged Xray rejected SNI helper configuration: %s", detail)
			}
			return fmt.Errorf("packaged Xray rejected SNI helper configuration: %w", checkErr)
		}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	errBuf := newTailBuffer(1024)
	core := &nativeCore{address: address, method: method, cancel: cancel, done: make(chan struct{})}
	if spoof != "" {
		core.tlsSummary = "SNI helper · " + spoof
	}
	go func() {
		defer close(core.done)
		defer os.Remove(configPath)
		cmd := coreprocess.Command(runCtx, bin, "run", "-c", configPath)
		cmd.Stdout, cmd.Stderr = &corelog.Writer{}, io.MultiWriter(errBuf, &corelog.Writer{})
		err := coreprocess.Run(cmd)
		if err != nil && errBuf.String() != "" {
			err = fmt.Errorf("%w: %s", err, errBuf.String())
		}
		core.err = err
	}()
	readyCtx, finish := context.WithTimeout(ctx, 5*time.Second)
	ok := byedpi.WaitReady(readyCtx, core.done, address)
	finish()
	if !ok || ctx.Err() != nil {
		core.stop()
		if err := ctx.Err(); err != nil {
			return err
		}
		if detail := errBuf.String(); detail != "" {
			return fmt.Errorf("official Xray did not start: %s", detail)
		}
		return errors.New("official Xray did not provide a working local SOCKS endpoint")
	}
	set.cores = append(set.cores, core)
	family := smartproxy.FamilyTLSRec
	if spoof != "" {
		family = smartproxy.FamilyFake
	}
	set.upstreams = append(set.upstreams, smartproxy.Upstream{
		Name: core.method, Addr: core.address, Family: family,
		// Go's trusted resolver provides IPs; Xray must not use a poisoned
		// Android system DNS resolver to locate filtered destinations.
		LocalDNS: true, LocalBypass: true, Rank: 3,
	})
	return nil
}
