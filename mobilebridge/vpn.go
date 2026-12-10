// Package mobilebridge exposes the KTest Go core to Android's UI and
// VpnService. The Android platform does not choose network strategies.
package mobilebridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
)

// AndroidVpnPacketAdapter is the HEV packet adapter for Android's TUN fd.
// Implementations only run packet forwarding; they do not choose routes or
// establish a separate Internet exit. Both HEV and Xray TUN forward flows
// to the session's chosen loopback SOCKS endpoint.
//
// All methods intentionally use gomobile-bind-compatible primitive types.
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

// vpnTunPlan contains the address/route policy owned by the Go core. The
// Kotlin VpnService only translates these values to Android Builder calls.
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

// VpnTunPlan is Android's OS-level configuration translation input. The
// existing Go networking core remains the single source of route policy.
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

// The Go SOCKS path implements UDP ASSOCIATE and encrypted packet DNS.
// Non-DNS UDP is only relayed through a verified foreign exit and never sent
// directly. The Android adapter still has to prove that it can start.
var coreSOCKSUDPReady = true
var coreIPv6VPNReady = true

// SetAndroidVpnPacketAdapter registers HEV for the session's packet policy. No
// transport or routing policy is implemented in this Kotlin adapter.
func SetAndroidVpnPacketAdapter(adapter AndroidVpnPacketAdapter) {
	vpnMu.Lock()
	if vpnActive {
		vpnMu.Unlock()
		return // Cannot swap the dataplane under a running VPN.
	}
	packetAdapter = adapter
	vpnMu.Unlock()
}

// SetAndroidXrayTunPaths configures the pinned Xray TUN adapter. At runtime,
// Go chooses the adapter order by connection mode.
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

func vpnCandidateAvailable() bool {
	xrayReady := xrayTun != nil && xrayTun.SupportsUDP() && xrayTun.SupportsIPv6()
	hevReady := packetAdapter != nil && packetAdapter.SupportsUDP() && packetAdapter.SupportsIPv6()
	return xrayReady || hevReady
}

func startHevFallbackLocked() bool {
	if packetAdapter == nil || !packetAdapter.SupportsUDP() || !packetAdapter.SupportsIPv6() {
		return false
	}
	if !packetAdapter.Start(vpnTunFD, vpnSOCKSEndpoint) || !packetAdapter.IsRunning() {
		packetAdapter.Stop()
		return false
	}
	activePacketAdapter = packetAdapter
	activeAdapterName = "HEV (automatic fallback)"
	return true
}

const maxVpnRecoveryAttempts = 3

// recoverStoppedPacketAdapterLocked runs only while vpnMu is held. It gives
// each detected dataplane failure a bounded recovery cycle and never reports
// an adapter active unless its process/native backend is running.
func recoverStoppedPacketAdapterLocked() {
	failed := activePacketAdapter
	if !vpnActive || failed == nil || failed.IsRunning() {
		return
	}
	if vpnRecoveryAttempts >= maxVpnRecoveryAttempts {
		failed.Stop()
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = "Automatic packet-adapter recovery budget exhausted"
		return
	}
	vpnRecoveryAttempts++

	switch {
	case xrayTun != nil && failed == xrayTun:
		reason := xrayTun.LastError()
		if reason == "" {
			reason = "Xray TUN exited unexpectedly"
		}
		xrayTun.Stop()
		xrayFallbackReason = reason
		if !startHevFallbackLocked() {
			activePacketAdapter = nil
			activeAdapterName = ""
			xrayFallbackReason += "; HEV fallback failed to start"
		}
	case packetAdapter != nil && failed == packetAdapter:
		packetAdapter.Stop()
		reason := "HEV packet adapter stopped unexpectedly"
		if xrayTun != nil && xrayTun.Start(vpnTunFD, vpnSOCKSEndpoint) && xrayTun.IsRunning() {
			activePacketAdapter = xrayTun
			activeAdapterName = "Xray TUN (recovered)"
			xrayFallbackReason = reason + "; recovered with Xray"
			return
		}
		xrayError := ""
		if xrayTun != nil {
			xrayError = xrayTun.LastError()
			xrayTun.Stop()
		}
		if startHevFallbackLocked() {
			xrayFallbackReason = reason + "; Xray retry failed"
			if xrayError != "" {
				xrayFallbackReason += ": " + xrayError
			}
			xrayFallbackReason += "; HEV restarted"
			return
		}
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = reason + "; Xray retry and HEV restart both failed"
	default:
		failed.Stop()
		activePacketAdapter = nil
		activeAdapterName = ""
		xrayFallbackReason = "Unknown Android packet adapter stopped"
	}
}

func vpnReportLocked() vpnReport {
	return vpnReportWithRecoveryLocked(true)
}

func vpnReportWithRecoveryLocked(recoverAdapter bool) vpnReport {
	proxyMu.Lock()
	running := activeProxy != nil
	serverlessDirect := running && activeProxy.mode == "serverless" && activeProxy.family == "both"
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
			// Recover the packet adapter itself without requiring a manual
			// disconnect/reconnect. Each failure consumes a bounded retry budget.
			if recoverAdapter {
				recoverStoppedPacketAdapterLocked()
			}
			if activePacketAdapter != nil && activePacketAdapter.IsRunning() {
				state.Active = true
				state.PacketAdapter = activeAdapterName
				state.FallbackReason = xrayFallbackReason
				state.Reason = "Packet adapter is running; per-connection route selection remains owned by Go."
				if serverlessDirect {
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
		} else if serverlessDirect && packetAdapter != nil {
			state.Reason = "Serverless packet routing is available. HEV is preferred; Xray TUN is the fallback."
		} else if xrayTun != nil {
			state.Reason = "Packet routing is available. Xray TUN will be attempted first; HEV is the automatic fallback."
		} else {
			state.Reason = "HEV packet routing is available; Android VPN permission is required."
		}
	}
	return state
}

// VpnCapability is a machine-readable live capability check, not a promise
// that a TUN session or network egress exists. Used by the owning service.
func VpnCapability() string {
	return vpnCapabilityJSON(true)
}

// VpnStatus observes the packet path without starting or recovering adapters.
// Android UI must not compete with the service that owns tunnel lifecycle.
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

// vpnPacketEndpoint chooses the packet path once for the whole TUN lifetime.
// Dual-stack Serverless uses one official Xray mixed inbound across proxy,
// TUN and adapter recovery. Single-family modes retain Go's family enforcement.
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

// AttachVpnTun is called only AFTER Android consent + Builder.establish().
// Dual-stack Serverless prefers HEV and one native profile. Xray's thin
// SOCKS TUN is the fallback. Other modes retain their Xray-first policy.
func AttachVpnTun(fd int) error {
	if fd < 0 {
		return errors.New("invalid Android TUN file descriptor")
	}
	vpnMu.Lock()
	defer vpnMu.Unlock()
	state := vpnReportLocked()
	if !state.Available {
		return errors.New(state.Reason)
	}
	if vpnActive {
		return errors.New("Android VPN dataplane is already running")
	}
	proxyMu.Lock()
	if activeProxy == nil {
		proxyMu.Unlock()
		return errors.New("Go connection core stopped before TUN attachment")
	}
	endpoint, preferHEV, err := vpnPacketEndpoint(activeProxy)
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
	hevAttempted := preferHEV && packetAdapter != nil && packetAdapter.SupportsUDP() && packetAdapter.SupportsIPv6()
	if hevAttempted {
		if startHevFallbackLocked() {
			activeAdapterName = "HEV (Serverless)"
			vpnActive = true
			return nil
		}
		vpnRecoveryAttempts++
		xrayFallbackReason = "HEV Serverless startup failed"
	}
	if xrayTun != nil {
		if xrayTun.Start(fd, endpoint) && xrayTun.IsRunning() {
			activePacketAdapter = xrayTun
			activeAdapterName = "Xray TUN"
			if hevAttempted {
				activeAdapterName = "Xray TUN (automatic fallback)"
			}
		} else {
			vpnRecoveryAttempts++ // Count the initial Xray failure in the bounded recovery budget.
			reason := xrayTun.LastError()
			if reason == "" {
				reason = "Xray TUN did not become healthy"
			}
			if xrayFallbackReason != "" {
				xrayFallbackReason += "; " + reason
			} else {
				xrayFallbackReason = reason
			}
			xrayTun.Stop()
		}
	}
	if activePacketAdapter == nil {
		if hevAttempted {
			return fmt.Errorf("Serverless packet adapters did not become healthy: %s", xrayFallbackReason)
		}
		if packetAdapter == nil || !packetAdapter.SupportsUDP() || !packetAdapter.SupportsIPv6() ||
			!packetAdapter.Start(fd, endpoint) || !packetAdapter.IsRunning() {
			if packetAdapter != nil {
				packetAdapter.Stop()
			}
			if xrayFallbackReason != "" {
				return fmt.Errorf("Xray TUN failed (%s); HEV fallback did not become healthy", xrayFallbackReason)
			}
			return errors.New("Android packet adapter did not become healthy")
		}
		activePacketAdapter = packetAdapter
		if xrayFallbackReason != "" {
			activeAdapterName = "HEV (automatic fallback)"
		} else {
			activeAdapterName = "HEV"
		}
	}
	vpnActive = true
	return nil
}

// StopVpnTun stops every possible packet process before Android closes its fd
// or the Go SOCKS listener disappears.
func StopVpnTun() {
	vpnMu.Lock()
	defer vpnMu.Unlock()
	stopVpnTunLocked()
}

// stopVpnTunLocked requires vpnMu and never acquires proxyMu itself.
func stopVpnTunLocked() {
	// Android may call StopVpnTun from both proxy teardown and VpnService
	// destruction. Once the fd and active adapter have been cleared, repeated
	// calls must be cheap and must not stop a newly attached adapter.
	if !vpnActive && vpnTunFD < 0 && vpnSOCKSEndpoint == "" &&
		activePacketAdapter == nil && activeAdapterName == "" {
		return
	}

	driver := activePacketAdapter
	fallback := packetAdapter
	xray := xrayTun
	vpnActive = false
	activePacketAdapter = nil
	activeAdapterName = ""
	vpnTunFD = -1
	vpnSOCKSEndpoint = ""
	xrayFallbackReason = ""
	vpnRecoveryAttempts = 0

	// Keep the lifecycle lock until every old adapter has stopped. Otherwise a
	// fast reconnect could attach a new TUN while this stale stop still tears
	// down the newly started Xray/HEV process.
	if driver != nil {
		driver.Stop()
	}
	if xray != nil && xray != driver {
		xray.Stop()
	}
	if fallback != nil && fallback != driver {
		fallback.Stop()
	}
}
