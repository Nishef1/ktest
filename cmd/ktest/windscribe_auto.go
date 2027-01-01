package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

const windscribeNodeWait = 4 * time.Second

type proxyDial func(ctx context.Context, host, port string) (net.Conn, error)

type windscribeAuto struct {
	bridge  *wsBridge
	site    proxyDial
	fetch   func()
	started sync.Once
}

func windscribeName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, zone := range []string{"windscribe.com", "windscribe.net", "whiskergalaxy.com", "totallyacdn.com", "staticnetcontent.com"} {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return true
		}
	}
	return false
}

func newWindscribeAuto(ctx context.Context, o connectOptions, proxy *smartproxy.Proxy, site proxyDial, settings smartproxy.Config) *windscribeAuto {
	logf, report := settings.Logf, settings.OnEvent
	if logf == nil {
		logf = log.New(io.Discard, "", 0).Printf
	}
	options := o.ws
	options.zapret = ""
	bridge := newWSBridge(options, site, report, logf)
	bridge.methods = proxy.WindscribeMethods
	bridge.carrierLocal = proxy.DialWindscribeCarrier
	bridge.catalog = newWSNodeCatalog()
	bridge.cut = loadCutMemory(filepath.Join(o.base, "cache", "windscribe-cut.json"), networkSignature(ctx))
	cache := filepath.Join(o.base, "cache", "windscribe-nodes.json")
	bridge.catalog.load(cache)
	return &windscribeAuto{bridge: bridge, site: site, fetch: func() {
		transport := &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return site(ctx, host, port)
		}}
		client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("Windscribe node-list redirects are not accepted")
		}}
		bridge.catalog.beginFetch()
		go func() {
			defer transport.CloseIdleConnections()
			bridge.catalog.run(ctx, client, cache, logf)
		}()
	}}
}

func (w *windscribeAuto) node(ctx context.Context, host string) bool {
	if net.ParseIP(host) == nil {
		return false
	}
	catalog := w.bridge.catalog
	limit := time.NewTimer(windscribeNodeWait)
	defer limit.Stop()
	for {
		catalog.mu.RLock()
		pending, changed := catalog.fetching > 0, catalog.changed
		catalog.mu.RUnlock()
		if len(catalog.matches(host)) > 0 {
			return true
		}
		if !pending {
			return false
		}
		select {
		case <-changed:
		case <-limit.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (w *windscribeAuto) Dial(ctx context.Context, host, port string) (net.Conn, error) {
	if windscribeName(host) {
		w.started.Do(w.fetch)
	}
	if w.node(ctx, host) {
		w.started.Do(w.fetch)
		return w.bridge.Dial(ctx, host, port)
	}
	return w.site(ctx, host, port)
}
