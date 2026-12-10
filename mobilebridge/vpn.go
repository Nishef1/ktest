package mobilebridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/xraycfg"
)

type AndroidVpnPacketAdapter interface {
	Start(fd int, socksAddress string) bool
	Stop()
	IsRunning() bool
	SupportsUDP() bool
	SupportsIPv6() bool
}

type androidXrayTun interface {
	AndroidVpnPacketAdapter
	LastError() string
}

type vpnTunPlan struct {
	MTU         int    `json:"mtu"`
	IPv4Address string `json:"ipv4_address"`
	IPv4Prefix  int    `json:"ipv4_prefix"`
	IPv6Address string `json:"ipv6_address"`
	IPv6Prefix  int    `json:"ipv6_prefix"`
	IPv4Route   string `json:"ipv4_route"`
	IPv6Route   string `json:"ipv6_route"`
	IPv4DNS     string `json:"ipv4_dns"`
	IPv6DNS     string `json:"ipv6_dns"`
}

var defaultTunPlan = vpnTunPlan{
	MTU:         1280,
	IPv4Address: "172.19.0.1", IPv4Prefix: 30,
	IPv6Address: "fdfe:dcba:9876::1", IPv6Prefix: 126,
	IPv4Route: "0.0.0.0", IPv6Route: "::",
	IPv4DNS: "1.1.1.1", IPv6DNS: "2606:4700:4700::1111",
}

func VpnTunPlan() string {
	raw, err := json.Marshal(defaultTunPlan)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

type vpnReport struct {
	Available              bool   `json:"available"`
	Active                 bool   `json:"active"`
	ProxyRunning           bool   `json:"proxy_running"`
	PacketAdapterInstalled bool   `json:"packet_adapter_installed"`
	PacketAdapter          string `json:"packet_adapter,omitempty"`
	PacketSelection        string `json:"packet_selection,omitempty"`
	MTU                    int    `json:"mtu,omitempty"`
	PacketRoute            string `json:"packet_route,omitempty"`
	DNSPolicy              string `json:"dns_policy,omitempty"`
	DestinationFamily      string `json:"destination_family,omitempty"`
	DomainInspection       bool   `json:"domain_inspection"`
	RecoveryUsed           int    `json:"recovery_used"`
	RecoveryLimit          int    `json:"recovery_limit"`
	FallbackReason         string `json:"fallback_reason,omitempty"`
	XrayError              string `json:"xray_error,omitempty"`
	UDPReady               bool   `json:"udp_ready"`
	IPv6Ready              bool   `json:"ipv6_ready"`
	SOCKSUDPImplemented    bool   `json:"socks_udp_implemented"`
	PacketDNSImplemented   bool   `json:"packet_dns_implemented"`
	Reason                 string `json:"reason"`
}

var vpnMu sync.Mutex
var packetAdapter AndroidVpnPacketAdapter // HEV, registered by Android
var xrayTun androidXrayTun                // pinned Xray TUN adapter
var activePacketAdapter AndroidVpnPacketAdapter
var activeAdapterName string
var vpnTunFD = -1
var vpnSOCKSEndpoint string
var xrayFallbackReason string
var vpnRecoveryAttempts int
var vpnActive bool
var vpnPacketSelection string

type vpnFallbackKey struct {
	network, mode, family, profile string
	split                          bool
}

var vpnRecentFallbacks = map[vpnFallbackKey]time.Time{}

var coreSOCKSUDPReady = true
var coreIPv6VPNReady = true

func SetAndroidVpnPacketAdapter(adapter AndroidVpnPacketAdapter) {
	vpnMu.Lock()
	if vpnActive {
		vpnMu.Unlock()
		return // Cannot swap the dataplane under a running VPN.
	}
	packetAdapter = adapter
	vpnMu.Unlock()
}

func SetAndroidXrayTunPaths(nativeDir, privateDir string) {
	vpnMu.Lock()
	defer vpnMu.Unlock()
	if vpnActive {
		return
	}
	if nativeDir == "" || privateDir == "" {
		xrayTun = nil
		return
	}
	xrayTun = newXrayTunPacketAdapter(nativeDir, privateDir)
}

func packetAdapterReady(adapter AndroidVpnPacketAdapter) bool {
	return adapter != nil && adapter.SupportsUDP() && adapter.SupportsIPv6()
}

func vpnCandidateAvailable() bool {
	return packetAdapterReady(xrayTun) || packetAdapterReady(packetAdapter)
}

func startHevLocked(name string) bool {
	if !packetAdapterReady(packetAdapter) {
		return false
	}
	if !packetAdapter.Start(vpnTunFD, vpnSOCKSEndpoint) || !packetAdapter.IsRunning() {
		packetAdapter.Stop()
		return false
	}
	activePacketAdapter = packetAdapter
	activeAdapterName = name
	return true
}

const maxVpnRecoveryAttempts = 3

func recoverStoppedPacketAdapterLocked() bool {
	failed := activePacketAdapter
	if !vpnActive || failed == nil {
		return false
	}
	if failed.IsRunning() {
		return true
	}
	if vpnRecoveryAttempts >= maxVpnRecoveryAttempts {
		failed.Stop()
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = "Automatic packet-adapter recovery budget exhausted"
		return false
	}
	vpnRecoveryAttempts++
	vpnPacketSelection = "Automatic recovery"

	switch {
	case xrayTun != nil && failed == xrayTun:
		reason := xrayTun.LastError()
		if reason == "" {
			reason = "Xray TUN exited unexpectedly"
		}
		xrayTun.Stop()
		xrayFallbackReason = reason
		if startHevLocked("HEV (automatic fallback)") {
			return true
		}
		xrayFallbackReason += "; HEV fallback failed to start"
		if packetAdapterReady(xrayTun) && vpnRecoveryAttempts < maxVpnRecoveryAttempts {
			vpnRecoveryAttempts++
			if xrayTun.Start(vpnTunFD, vpnSOCKSEndpoint) && xrayTun.IsRunning() {
				activePacketAdapter = xrayTun
				activeAdapterName = "Xray TUN (recovered)"
				xrayFallbackReason += "; Xray restarted"
				return true
			}
			if detail := xrayTun.LastError(); detail != "" {
				xrayFallbackReason += "; Xray restart failed: " + detail
			} else {
				xrayFallbackReason += "; Xray restart failed"
			}
			xrayTun.Stop()
		}
		activePacketAdapter = nil
		activeAdapterName = ""
		return false
	case packetAdapter != nil && failed == packetAdapter:
		packetAdapter.Stop()
		reason := "HEV packet adapter stopped unexpectedly"
		if packetAdapterReady(xrayTun) && xrayTun.Start(vpnTunFD, vpnSOCKSEndpoint) && xrayTun.IsRunning() {
			activePacketAdapter = xrayTun
			activeAdapterName = "Xray TUN (recovered)"
			xrayFallbackReason = reason + "; recovered with Xray"
			return true
		}
		xrayError := ""
		if packetAdapterReady(xrayTun) {
			xrayError = xrayTun.LastError()
			xrayTun.Stop()
		}
		if startHevLocked("HEV (automatic fallback)") {
			xrayFallbackReason = reason + "; Xray retry failed"
			if xrayError != "" {
				xrayFallbackReason += ": " + xrayError
			}
			xrayFallbackReason += "; HEV restarted"
			return true
		}
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = reason + "; Xray retry and HEV restart both failed"
		return false
	default:
		failed.Stop()
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = "Unknown Android packet adapter stopped"
		return false
	}
}

func vpnReportLocked() vpnReport {
	return vpnReportWithRecoveryLocked(true)
}

func vpnReportWithRecoveryLocked(recoverAdapter bool) vpnReport {
	proxyMu.Lock()
	running := activeProxy != nil
	var family, dnsPolicy string
	var nativeProfile, split, serverlessDirect bool
	if running {
		family, dnsPolicy = activeProxy.family, activeProxy.dnsPolicy
		nativeProfile, split = activeProxy.mode == "serverless", activeProxy.split
		serverlessDirect = nativeProfile && family == "both"
	}
	proxyMu.Unlock()
	state := vpnReport{
		ProxyRunning:           running,
		PacketAdapterInstalled: packetAdapter != nil || xrayTun != nil,
		UDPReady:               coreSOCKSUDPReady,
		IPv6Ready:              coreIPv6VPNReady,
		SOCKSUDPImplemented:    true,
		PacketDNSImplemented:   true,
	}
	if xrayTun != nil {
		state.XrayError = xrayTun.LastError()
	}
	switch {
	case !running:
		state.Reason = "Start the existing Go connection core first."
	case !coreSOCKSUDPReady:
		state.Reason = "Go SOCKS UDP and encrypted packet DNS are implemented, but the live Android packet path is not validated."
	case !coreIPv6VPNReady:
		state.Reason = "IPv6 whole-device routing has not been validated."
	case !vpnCandidateAvailable():
		state.Reason = "Neither the Xray TUN adapter nor the HEV fallback supports the required UDP and IPv6 packet path."
	default:
		state.Available = true
		if vpnActive {
			runningAdapter := false
			if recoverAdapter {
				runningAdapter = recoverStoppedPacketAdapterLocked()
			} else if activePacketAdapter != nil {
				runningAdapter = activePacketAdapter.IsRunning()
			}
			if runningAdapter {
				state.Active = true
				state.PacketAdapter = activeAdapterName
				state.PacketSelection = vpnPacketSelection
				state.MTU = defaultTunPlan.MTU
				state.PacketRoute = "Go SOCKS"
				state.DNSPolicy = dnsPolicy
				state.DestinationFamily = family
				state.DomainInspection = activePacketAdapter == xrayTun && xraycfg.TunSniffingEnabled(family, nativeProfile, split)
				state.FallbackReason = xrayFallbackReason
				state.Reason = "Packet adapter is running; per-connection route selection remains owned by Go."
				if serverlessDirect {
					state.PacketRoute = "Native Serverless SOCKS"
					state.Reason = "Packet adapter is running; the selected native Serverless profile owns DNS and routing."
				}
			} else {
				state.Active = false
				state.FallbackReason = xrayFallbackReason
				state.Reason = "The packet adapter stopped; VPN traffic is not verified."
				if recoverAdapter {
					state.Reason = "The packet adapter stopped and automatic fallback failed; VPN traffic is not verified."
				}
			}
		} else {
			state.Reason = "Packet routing is available. A compatible engine will be selected at attachment."
		}
	}
	if vpnActive {
		state.RecoveryUsed = vpnRecoveryAttempts
		state.RecoveryLimit = maxVpnRecoveryAttempts
	}
	return state
}

func VpnCapability() string {
	return vpnCapabilityJSON(true)
}

func VpnStatus() string {
	return vpnCapabilityJSON(false)
}

func vpnCapabilityJSON(recoverAdapter bool) string {
	vpnMu.Lock()
	state := vpnReportWithRecoveryLocked(recoverAdapter)
	vpnMu.Unlock()
	body, err := json.Marshal(state)
	if err != nil {
		return `{"available":false,"active":false,"reason":"VPN status is unavailable"}`
	}
	return string(body)
}

func vpnPacketEndpoint(s *proxySession) (address string, preferHEV bool, err error) {
	if s.mode == "serverless" && s.family == "both" {
		if s.split || s.localCores == nil || len(s.localCores.upstreams) != 1 {
			return "", false, errors.New("Serverless VPN requires one unsplit native profile")
		}
		u := s.localCores.upstreams[0]
		host, port, splitErr := net.SplitHostPort(u.Addr)
		number, portErr := strconv.Atoi(port)
		if splitErr != nil || host != "127.0.0.1" || portErr != nil || number < 1 || number > 65535 || !u.LocalBypass || u.LocalDNS || u.Exit {
			return "", false, errors.New("Serverless VPN requires a trusted IPv4 loopback SOCKS endpoint")
		}
		return u.Addr, true, nil
	}
	if s.socks == nil {
		return "", false, errors.New("Go SOCKS listener is unavailable")
	}
	return s.socks.Addr().String(), false, nil
}

func AttachVpnTun(fd int) error {
	if fd < 0 {
		return errors.New("invalid Android TUN file descriptor")
	}
	vpnMu.Lock()
	defer vpnMu.Unlock()
	if vpnActive {
		return errors.New("Android VPN dataplane is already running")
	}
	state := vpnReportLocked()
	if !state.Available {
		return errors.New(state.Reason)
	}
	proxyMu.Lock()
	if activeProxy == nil {
		proxyMu.Unlock()
		return errors.New("Go connection core stopped before TUN attachment")
	}
	endpoint, preferHEV, err := vpnPacketEndpoint(activeProxy)
	key := vpnFallbackKey{network: currentRouteNetworkToken(), mode: activeProxy.mode, family: activeProxy.family, split: activeProxy.split}
	if err == nil && preferHEV {
		key.profile = activeProxy.localCores.upstreams[0].Name
	}
	proxyMu.Unlock()
	if err != nil {
		return err
	}

	vpnTunFD, vpnSOCKSEndpoint = fd, endpoint
	defer func() {
		if !vpnActive {
			vpnTunFD, vpnSOCKSEndpoint = -1, ""
		}
	}()
	vpnRecoveryAttempts = 0
	activePacketAdapter = nil
	activeAdapterName = ""
	xrayFallbackReason = ""
	now := time.Now()
	for k, expires := range vpnRecentFallbacks {
		if !now.Before(expires) {
			delete(vpnRecentFallbacks, k)
		}
	}
	learn := key.network != "" && (preferHEV || key.split || key.family == "ipv4" || key.family == "ipv6") &&
		packetAdapterReady(packetAdapter) && packetAdapterReady(xrayTun)
	_, remembered := vpnRecentFallbacks[key]
	warm := learn && remembered
	hevFirst := preferHEV != warm
	vpnPacketSelection = "Profile default"
	if warm {
		vpnPacketSelection = "Recent startup fallback"
	}
	for _, useHEV := range []bool{hevFirst, !hevFirst} {
		name := "Xray TUN"
		if useHEV {
			if !packetAdapterReady(packetAdapter) {
				continue
			}
			name = "HEV"
			if preferHEV {
				name = "HEV (Serverless)"
			}
		} else if !packetAdapterReady(xrayTun) {
			continue
		}
		if xrayFallbackReason != "" {
			if useHEV {
				name = "HEV (automatic fallback)"
			} else {
				name = "Xray TUN (automatic fallback)"
			}
		}
		started := false
		reason := ""
		if useHEV {
			started = startHevLocked(name)
			reason = "HEV startup failed"
			if preferHEV {
				reason = "HEV Serverless startup failed"
			}
		} else if xrayTun.Start(fd, endpoint) && xrayTun.IsRunning() {
			activePacketAdapter, activeAdapterName = xrayTun, name
			started = true
		} else {
			reason = xrayTun.LastError()
			if reason == "" {
				reason = "Xray TUN did not become healthy"
			}
			xrayTun.Stop()
		}
		if started {
			if xrayFallbackReason != "" {
				vpnPacketSelection = "Automatic startup fallback"
				if learn && !warm && useHEV != preferHEV && len(vpnRecentFallbacks) < 32 {
					vpnRecentFallbacks[key] = now.Add(10 * time.Minute)
				}
			} else if !warm && useHEV != preferHEV {
				vpnPacketSelection = "Only compatible engine"
			}
			vpnActive = true
			return nil
		}
		if warm {
			delete(vpnRecentFallbacks, key)
		}
		vpnRecoveryAttempts++
		if xrayFallbackReason != "" {
			xrayFallbackReason += "; "
		}
		xrayFallbackReason += reason
	}
	return fmt.Errorf("Android packet adapters did not become healthy: %s", xrayFallbackReason)
}

func StopVpnTun() {
	vpnMu.Lock()
	defer vpnMu.Unlock()
	stopVpnTunLocked()
}

func stopVpnTunLocked() {
	if !vpnActive && vpnTunFD < 0 && vpnSOCKSEndpoint == "" &&
		activePacketAdapter == nil && activeAdapterName == "" {
		return
	}

	driver := activePacketAdapter
	vpnActive = false
	activePacketAdapter = nil
	activeAdapterName = ""
	vpnTunFD = -1
	vpnSOCKSEndpoint = ""
	vpnPacketSelection = ""
	xrayFallbackReason = ""
	vpnRecoveryAttempts = 0

	if driver != nil {
		driver.Stop()
	}
}
