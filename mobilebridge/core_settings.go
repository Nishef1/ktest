package mobilebridge

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/connectionsession"
	"github.com/Nishef1/ktest/internal/corelog"
	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

var (
	coreSettingsMu sync.RWMutex
	coreSettings   = coresettings.Default()
	deviceCAs      string
)

func ValidateCoreSettings(raw string) error {
	_, err := coresettings.Parse(raw)
	return err
}

func ConfigureCore(raw, deviceCertificates string) error {
	settings, err := coresettings.Parse(raw)
	if err != nil {
		return err
	}
	if !proxyStartMu.TryLock() {
		return errors.New("finish startup before applying core settings")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() {
		return errors.New("disconnect before applying core settings")
	}
	var roots *x509.CertPool
	if settings.TrustDevice && deviceCertificates != "" {
		if roots, err = x509.SystemCertPool(); err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(deviceCertificates)) {
			roots = nil
		}
	}
	coreSettingsMu.Lock()
	coreSettings = settings
	deviceCAs = ""
	if roots != nil {
		deviceCAs = deviceCertificates
	}
	coreSettingsMu.Unlock()
	connectiondns.SetRoots(roots)
	corelog.SetLevel(settings.LogLevel)
	xraycfg.SetOptions(xraycfg.Options{LogLevel: settings.LogLevel, Sniffing: settings.Sniffing, RouteOnly: settings.RouteOnly})
	return nil
}

func currentCoreSettings() coresettings.Settings {
	coreSettingsMu.RLock()
	defer coreSettingsMu.RUnlock()
	return coreSettings
}

func currentDeviceCAs() string {
	coreSettingsMu.RLock()
	defer coreSettingsMu.RUnlock()
	return deviceCAs
}

func CoreLog() string { return corelog.Text() }

func ClearCoreLog() { corelog.Clear() }

func logCoreEvent(e smartproxy.Event) {
	target := net.JoinHostPort(e.Host, e.Port)
	switch {
	case e.Blocked:
		corelog.Add("info", "route", target+" blocked")
	case e.Err != "":
		corelog.Add("warning", "route", target+": "+e.Err)
	case e.OK || e.TCPOnly:
		corelog.Add("info", "route", target+" through "+e.Path)
	}
}

func applyCoreDNS(config *smartproxy.Config, settings coresettings.Settings) (func(), error) {
	hosts, err := coresettings.ParseHosts(settings.Hosts)
	if err != nil {
		return nil, err
	}
	if len(hosts) > 0 {
		config.MapHost = hosts.Find
		config.Resolve = hosts.Resolver(config.Resolve, false)
		config.Resolve6 = hosts.Resolver(config.Resolve6, true)
		config.ExchangeDNS = hosts.Exchange(config.ExchangeDNS)
	}
	server := settings.DirectServer()
	if server == "" {
		return func() {}, nil
	}
	lookup, closeIdle, err := connectiondns.DirectLookup(server)
	if err != nil {
		return nil, fmt.Errorf("direct DNS: %w", err)
	}
	config.LookupDirect = lookup
	return closeIdle, nil
}

type sessionListeners struct {
	http, tun, lan, lanError string
	stopLAN                  func()
}

func startListeners(ctx context.Context, proxy *smartproxy.Proxy, android bool, settings coresettings.Settings) (*connectionsession.Session, sessionListeners, error) {
	var out sessionListeners
	socks, http := localProxyAddresses(android)
	vpn := android && wholeDevice.Load()
	private := vpn && !settings.LocalProxy
	policy := smartproxy.ListenerPolicy{DenyUDP: android && !settings.UDP && !private}
	if private {
		socks = "127.0.0.1:0"
	}
	session, err := connectionsession.StartWith(ctx, proxy, socks, policy)
	if err != nil {
		return nil, out, listenerError("SOCKS5", socks, err)
	}
	if !private {
		if out.http, err = session.StartHTTP(http, nil); err != nil {
			session.Stop()
			return nil, out, listenerError("HTTP", http, err)
		}
	}
	if vpn && policy.DenyUDP {
		if out.tun, err = session.StartSOCKS("127.0.0.1:0", smartproxy.ListenerPolicy{}); err != nil {
			session.Stop()
			return nil, out, fmt.Errorf("the VPN's own SOCKS listener did not start: %w", err)
		}
	}
	if android && settings.LAN {
		out.lan, out.stopLAN, out.lanError = shareLAN(session, settings)
	}
	return session, out, nil
}

func shareLAN(session *connectionsession.Session, settings coresettings.Settings) (string, func(), string) {
	shared := smartproxy.ListenerPolicy{LAN: true, DenyUDP: !settings.UDP}
	if settings.LANAuth {
		shared.User, shared.Password = settings.LANUser, settings.LANPassword
	}
	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(settings.LANPort))
	bound, stop, err := session.StartShared(address, func(ctx context.Context, l net.Listener) error {
		return serveLAN(ctx, session.Proxy, l, session.SOCKS.Addr().String(), shared)
	})
	if err != nil {
		failure := listenerError("LAN sharing", address, err).Error()
		corelog.Add("error", "lan", failure)
		return "", nil, failure
	}
	return bound, stop, ""
}

func ShareConnection(raw string) error {
	settings, err := coresettings.Parse(raw)
	if err != nil {
		return err
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	session := activeProxy
	if session == nil || session.core == nil || session.core.Proxy == nil {
		return nil
	}
	if session.stopLAN != nil {
		session.stopLAN()
	}
	session.lanAddress, session.stopLAN, session.lanError = "", nil, ""
	if settings.LAN {
		session.lanAddress, session.stopLAN, session.lanError = shareLAN(session.core, settings)
	}
	if session.lanError != "" {
		return errors.New(session.lanError)
	}
	return nil
}
