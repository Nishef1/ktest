package mobilebridge

import (
	"context"
	"errors"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionpolicy"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

type fastCarrier struct {
	address string
	cancel  context.CancelFunc
	session *connectionsession.Session
	cores   *localCoreSet
	chain   *chainRun
}

func aetherFastEligible(method, fragment string) bool {
	if fragment != "auto" {
		return false
	}
	switch method {
	case "", "auto", "masque-h2", "gool-h2", "mim-h2":
		return true
	default:
		return false
	}
}

func startFastCarrier(ctx context.Context, nativeDir, privateDir string) (*fastCarrier, error) {
	routes := currentAetherTLS().Transport.Routes
	return startFastPaths(ctx, nativeDir, privateDir, routes.SNISpoofDomain != "" && routes.AntiDPI != "off", true)
}

func removeCorePaths(proxy *smartproxy.Proxy, upstreams []smartproxy.Upstream, address string) {
	for _, u := range upstreams {
		if u.Addr == address {
			proxy.Remove(u.Name)
		}
	}
}

func startFastPaths(ctx context.Context, nativeDir, privateDir string, withXray, xrayRequired bool) (_ *fastCarrier, err error) {
	if nativeDir == "" {
		return nil, errors.New("Fast carrier needs the packaged core directory")
	}
	cores, err := launchAndroidLocalCores(ctx, nativeDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			cores.stop()
		}
	}()
	if withXray {
		if err := attachAndroidXray(ctx, cores, nativeDir, privateDir); err != nil && xrayRequired {
			return nil, err
		}
	}
	config := smartproxy.Config{
		Upstreams:        append(append(smartproxy.PlainUpstreams(), smartproxy.DesyncUpstreams()...), cores.upstreams...),
		RecoverIPHostSNI: true,
	}
	connectionpolicy.Configure("fast", &config)
	// This is the pre-exit bootstrap of a protected mode. Do not send the
	// user's selected plaintext resolver outside the eventual verified exit.
	if config.Resolve, config.Resolve6, err = connectiondns.MobileResolvers("fast", ""); err != nil {
		return nil, err
	}
	proxy, err := smartproxy.New(config)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	session, err := connectionsession.Start(runCtx, proxy, "127.0.0.1:0")
	if err != nil {
		cancel()
		return nil, err
	}
	c := &fastCarrier{address: session.SOCKS.Addr().String(), cancel: cancel, session: session, cores: cores}
	for _, child := range cores.cores {
		go func() {
			select {
			case <-runCtx.Done():
			case <-child.done:
				removeCorePaths(proxy, cores.upstreams, child.address)
			}
		}()
	}
	return c, nil
}

func (c *fastCarrier) stop() {
	if c.chain != nil {
		c.chain.close()
		return
	}
	c.cancel()
	c.session.Stop()
	c.cores.stop()
}

// StartNativeModeViaFast runs Aether, Mozilla, Psiphon or Tor with outbound
// connections carried by a private Fast proxy (Go ClientHello cuts, ByeDPI and
// learned priors).
func StartNativeModeViaFast(mode, method, libraryDir, stateDir, privateDir string) (string, error) {
	if mode != "aether" && mode != "mozilla" && mode != "tor" && mode != "psiphon" {
		return "", errors.New("only Aether, Mozilla, Psiphon and Tor can run through Fast")
	}
	return startProxy(mode, "", &nativeOptions{method: method, libraryDir: libraryDir, stateDir: stateDir, viaFast: true, privateDir: privateDir}, "")
}
