package mobilebridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/autoconnect"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
)

type autoConnectState struct {
	Stage    string `json:"stage"`
	Message  string `json:"message"`
	Winner   string `json:"winner"`
	RecipeID string `json:"recipe_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Firewall string `json:"firewall,omitempty"`
	StoreDir string `json:"-"`
}

var (
	autoStateMu  sync.Mutex
	autoState    autoConnectState
	autoProfiles = autoconnect.NewClassifierCache(autoconnect.DefaultClassifierCacheTTL)
	autoMemStore = autoconnect.NewStore("")
)

func activeAutoStore() *autoconnect.Store {
	autoStateMu.Lock()
	dir := autoState.StoreDir
	autoStateMu.Unlock()
	if dir != "" {
		return autoconnect.NewStore(filepath.Join(dir, "autoconnect-cache.json"))
	}
	return autoMemStore
}

func setAutoConnectStoreDir(dir string) {
	if dir == "" {
		return
	}
	autoStateMu.Lock()
	autoState.StoreDir = dir
	autoStateMu.Unlock()
}

// resetAutoConnectStatus forgets the previous session's badge so a new
// connection never shows the last one's transport.
func resetAutoConnectStatus() {
	autoStateMu.Lock()
	autoState = autoConnectState{StoreDir: autoState.StoreDir}
	autoStateMu.Unlock()
}

func recordAutoConnectEvent(ev autoconnect.Event) {
	autoStateMu.Lock()
	autoState.Stage = string(ev.Stage)
	autoState.Message = ev.Message
	if ev.Label != "" {
		autoState.Winner = ev.Label
	}
	if ev.RecipeID != "" {
		autoState.RecipeID = ev.RecipeID
	}
	autoStateMu.Unlock()
}

// recordAutoConnectWinner reports the transport that passed verification.
func recordAutoConnectWinner(label string) {
	recordAutoConnectEvent(autoconnect.Event{
		Stage:    autoconnect.StageConnected,
		Message:  "Connected via " + label,
		RecipeID: label,
		Label:    label,
		At:       time.Now(),
	})
}

// AutoConnectStatus returns the live connection stage, transport badge and
// detected firewall label as JSON for Android UI polling.
func AutoConnectStatus() string {
	autoStateMu.Lock()
	snap := autoState
	autoStateMu.Unlock()
	raw, err := json.Marshal(snap)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func classifyForActiveNetwork(ctx context.Context) pathdiag.FirewallProfile {
	netKey := currentRouteNetworkToken()
	fw, cached := autoProfiles.Get(netKey)
	if !cached {
		recordAutoConnectEvent(autoconnect.Event{
			Stage:   autoconnect.StageClassifying,
			Message: "Classifying firewall…",
			At:      time.Now(),
		})
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		fw = pathdiag.ClassifyFirewall(cctx, pathdiag.DefaultFirewallProber{})
		autoProfiles.Set(netKey, fw)
	}
	autoStateMu.Lock()
	autoState.Firewall = fw.Label
	autoStateMu.Unlock()
	return fw
}

func profileArgValue(p aether.Profile, flag string) string {
	for i := 0; i+1 < len(p.Args); i++ {
		if p.Args[i] == flag {
			return strings.ToLower(p.Args[i+1])
		}
	}
	return ""
}

// orderProfilesForFirewall reorders and filters live Aether profiles using the
// detected firewall traits and this network's upload stall penalties.
func orderProfilesForFirewall(profiles []aether.Profile, fw pathdiag.FirewallProfile) []aether.Profile {
	penalties := activeAutoStore().Penalties(currentRouteNetworkToken())
	filtered := make([]aether.Profile, 0, len(profiles))
	for _, p := range profiles {
		method := p.Method()
		sni := profileArgValue(p, "--masque-sni")
		isV6 := p.Has("-6") || strings.Contains(strings.ToLower(p.Label), "ipv6") || strings.Contains(strings.ToLower(p.Label), "v6")
		// Never keep blocked www.cloudflare.com on IPv4 masque-h2 when whitelist is active.
		if fw.IPv4WhitelistActive && !isV6 && method == "masque-h2" && sni == "www.cloudflare.com" {
			continue
		}
		filtered = append(filtered, p)
	}
	if len(filtered) == 0 {
		filtered = append([]aether.Profile(nil), profiles...)
	}

	score := func(p aether.Profile) int {
		method := p.Method()
		sni := profileArgValue(p, "--masque-sni")
		ciphers := profileArgValue(p, "--tls-ciphers")
		label := strings.ToLower(p.Label)
		isV6 := p.Has("-6") || strings.Contains(label, "ipv6") || strings.Contains(label, "v6")
		isFirefox := strings.Contains(label, "firefox") || strings.Contains(ciphers, "firefox")
		isChrome := strings.Contains(label, "chrome")
		s := 40
		switch {
		case fw.IPv4WhitelistActive:
			switch method {
			case "masque-h3":
				s = 0
			case "masque-h2":
				s = 10
				if sni == "chatgpt.com" || sni == "www.chess.com" || sni == "cloudflareinsights.com" {
					s = 5
				}
			case "gool-h2", "gool-h3", "wireguard":
				s = 25
			}
		case fw.UploadPacketThrottle:
			switch {
			case method == "masque-h3" && p.ExitNode() == "udp-stun":
				// Field-verified winner on throttled IR lines: 2x STUN + fake QUIC v2.
				s = 0
			case method == "masque-h3":
				s = 5
			case method == "masque-h2" && isFirefox:
				s = 8
			case method == "wireguard":
				s = 15
			case method == "masque-h2" && (isChrome || !isFirefox):
				s = 50
			}
		}
		if fw.IPv6Available && isV6 {
			s -= 15
		}
		if fw.UDP15PacketDrop {
			if method == "masque-h3" {
				s += 20
				if p.ExitNode() == "udp-stun" {
					// KTest's clean-room 2x STUN + fake QUIC v2 opener avoids the 15-packet drop.
					s -= 12
				} else if p.ExitNode() == "udp-noise" {
					s -= 4
				}
			} else if method == "masque-h2" {
				s -= 10
			}
		}
		if fw.UploadPacketThrottle && p.LocalCarrier() && (method == "masque-h2" || method == "gool-h2" || method == "mim-h2") {
			// Give carried TCP Fast anti-DPI a fair edge when direct H2 is throttled.
			s -= 5
		}
		if (p.ExitNode() == "udp-stun" || p.ExitNode() == "udp-noise") && (method == "wireguard" || method == "gool-h3") {
			s -= 3
		}
		if pen := penalties[p.Label]; pen > 0 {
			s += pen
		}
		return s
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return score(filtered[i]) < score(filtered[j])
	})
	return filtered
}

type uploadHealthAction int

const (
	uploadHealthAccept uploadHealthAction = iota
	uploadHealthAcceptWinner
	uploadHealthRejectStall
)

// classifyUploadHealth distinguishes a genuine mid-stream upload stall (bytes
// moved, then froze across the 6-15 packet window) from a slow pre-transfer
// connect timeout (BytesSent == 0) or Cloudflare's bot HTTP 403 returned AFTER
// the entire payload finished uploading cleanly over WARP.
func classifyUploadHealth(res egresscheck.UploadProbeResult) uploadHealthAction {
	if res.Status == egresscheck.UploadHealthy {
		return uploadHealthAcceptWinner
	}
	if res.TargetBytes > 0 && res.BytesSent >= res.TargetBytes && res.HTTPStatus == http.StatusForbidden {
		return uploadHealthAcceptWinner
	}
	if res.Status == egresscheck.UploadStalled && res.BytesSent > 0 {
		return uploadHealthRejectStall
	}
	return uploadHealthAccept
}

// verifyExitUploadHealth runs a bounded sustained upload probe through the
// newly established candidate SOCKS port. Only a genuine mid-stream stall
// penalizes the candidate and rejects it so discover() promotes the next one.
func verifyExitUploadHealth(ctx context.Context, socksAddr string, p aether.Profile) error {
	recordAutoConnectEvent(autoconnect.Event{
		Stage:    autoconnect.StageVerifyingUpload,
		Message:  "Verifying upload stability on " + p.Label + "…",
		RecipeID: p.Label,
		Label:    p.Label,
		At:       time.Now(),
	})
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res := egresscheck.ProbeUpload(pctx, egresscheck.UploadProbeConfig{
		SOCKS:        socksAddr,
		TotalBytes:   512 << 10,
		StallTimeout: 3 * time.Second,
		TotalTimeout: 10 * time.Second,
	})
	switch classifyUploadHealth(res) {
	case uploadHealthRejectStall:
		_ = activeAutoStore().RecordPenalty(currentRouteNetworkToken(), p.Label, 100)
		recordAutoConnectEvent(autoconnect.Event{
			Stage:    autoconnect.StageStalled,
			Message:  "Upload stalled on " + p.Label + "; switching candidate…",
			RecipeID: p.Label,
			Label:    p.Label,
			Err:      res.Detail,
			At:       time.Now(),
		})
		return fmt.Errorf("upload stalled on %s: %s", p.Label, res.Detail)
	case uploadHealthAcceptWinner:
		_ = activeAutoStore().Forgive(currentRouteNetworkToken(), p.Label)
	}
	recordAutoConnectWinner(p.Label)
	autoStateMu.Lock()
	if autoState.Firewall != "" {
		autoState.Reason = "selected for " + autoState.Firewall
	}
	autoStateMu.Unlock()
	return nil
}
