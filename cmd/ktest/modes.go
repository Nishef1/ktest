package main

import (
	"fmt"
	"github.com/Nishef1/ktest/internal/connectionpolicy"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"strings"
)

// ConnectionMode is an explicit user choice, never inferred from an open port.
// Modes control ktest's managed SOCKS/HTTP traffic, not arbitrary OS sockets.
type ConnectionMode string

func connectionCoverage(o connectOptions) string {
	if o.mode.isWindscribe() {
		return "Windscribe app only; configure its HTTP proxy; Windscribe owns system coverage"
	}
	if o.tun && o.mode == ModeServer {
		return "Whole PC via TUN; UDP works when the server carries it (not through SSH, Tor or Psiphon); IKEv2 servers use the Windows VPN instead"
	}
	if o.tun && o.mode.tunUDP() {
		return "Whole PC TCP and UDP via TUN; UDP (QUIC, calls) rides the WARP exit; LAN/helpers exempt; activation is verified separately"
	}
	if o.tun {
		return "Whole PC TCP requested via TUN; LAN/helpers exempt, most UDP blocked; activation is verified separately"
	}
	return "Proxy apps only; configure SOCKS5/HTTP in each app; other applications keep their own route"
}

const (
	ModeBalanced         ConnectionMode = "balanced"
	ModeFast             ConnectionMode = "fast"              // fastest usable; identity may change
	ModeWindscribe       ConnectionMode = "windscribe"        // bootstrap, real VPN is external
	ModeWindscribeAether ConnectionMode = "windscribe-aether" // explicit WARP carrier for OpenVPN TCP
	ModeAether           ConnectionMode = "aether"            // verified WARP exits only
	ModePsiphon          ConnectionMode = "psiphon"           // Aether's Psiphon profiles only
	ModeTor              ConnectionMode = "tor"               // verified Tor exit only
	ModeServer           ConnectionMode = "server"
)

func parseConnectionMode(v string) (ConnectionMode, error) {
	m := ConnectionMode(strings.ToLower(strings.TrimSpace(v)))
	switch m {
	case ModeBalanced, ModeFast, ModeWindscribe, ModeWindscribeAether, ModeAether, ModePsiphon, ModeTor, ModeServer:
		return m, nil
	default:
		return "", fmt.Errorf("unknown -mode %q; use balanced, fast, windscribe, windscribe-aether, aether, psiphon, tor, or server", v)
	}
}

func (m ConnectionMode) exitOnly() bool {
	return m == ModeAether || m == ModePsiphon || m == ModeTor || m == ModeWindscribeAether || m == ModeServer
}

func (m ConnectionMode) allowsXray() bool {
	return !m.exitOnly()
}

func (m ConnectionMode) tunUDP() bool { return m == ModeAether || m == ModeServer }

func (m ConnectionMode) anyExit() bool { return m == ModeAether || m == ModeServer }

func (m ConnectionMode) isWindscribe() bool { return m == ModeWindscribe || m == ModeWindscribeAether }

func (m ConnectionMode) configure(cfg *smartproxy.Config) {
	connectionpolicy.Configure(string(m), cfg)
}

func (m ConnectionMode) message() string {
	if m == ModeServer {
		return "Your own server: every connection goes through it; nothing falls back to the direct line."
	}
	if details := connectionpolicy.Details(string(m)); details != "" {
		return details
	}
	return "Unknown"
}
