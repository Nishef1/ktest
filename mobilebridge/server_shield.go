package mobilebridge

import (
	"context"
	"net"
	"time"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

const (
	splitWrites = 2
	splitPiece  = 24
	splitPause  = 6 * time.Millisecond
)

type splitConn struct {
	net.Conn
	left int
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.left == 0 {
		return c.Conn.Write(b)
	}
	c.left--
	written := 0
	for size := 4; written < len(b); size = splitPiece {
		end := min(written+size, len(b))
		n, err := c.Conn.Write(b[written:end])
		written += n
		if err != nil {
			return written, err
		}
		if written < len(b) {
			time.Sleep(splitPause)
		}
	}
	return written, nil
}

func serverTricks() []smartproxy.Upstream {
	var out []smartproxy.Upstream
	for _, u := range append(smartproxy.PlainUpstreams(), smartproxy.DesyncUpstreams()...) {
		if u.Via == "" && u.Takeover == nil {
			out = append(out, u)
		}
	}
	return out
}

func startServerCarrier(ctx context.Context, nativeDir, privateDir string) (*fastCarrier, error) {
	cores := &localCoreSet{}
	if nativeDir != "" {
		if started, err := launchAndroidLocalCores(ctx, nativeDir); err == nil {
			cores = started
			routes := currentAetherTLS().Transport.Routes
			if routes.SNISpoofDomain != "" && routes.AntiDPI != "off" {
				_ = attachAndroidXray(ctx, cores, nativeDir, privateDir)
			}
		}
	}
	return startServerCarrierWith(append(serverTricks(), cores.upstreams...), cores)
}

func startServerCarrierWith(upstreams []smartproxy.Upstream, cores *localCoreSet) (*fastCarrier, error) {
	config := smartproxy.Config{Upstreams: upstreams, KeepHost: true, MaxParallel: 6, Stagger: 200 * time.Millisecond}
	var err error
	if config.Resolve, config.Resolve6, err = connectiondns.MobileResolvers("fast", ""); err != nil {
		cores.stop()
		return nil, err
	}
	proxy, err := smartproxy.New(config)
	if err != nil {
		cores.stop()
		return nil, err
	}
	running, cancel := context.WithCancel(context.Background())
	session, err := connectionsession.Start(running, proxy, "127.0.0.1:0")
	if err != nil {
		cancel()
		cores.stop()
		return nil, err
	}
	carrier := &fastCarrier{address: session.SOCKS.Addr().String(), cancel: cancel, session: session, cores: cores}
	for _, child := range cores.cores {
		go func() {
			select {
			case <-running.Done():
			case <-child.done:
				removeCorePaths(proxy, cores.upstreams, child.address)
			}
		}()
	}
	return carrier, nil
}
