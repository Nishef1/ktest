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
	"github.com/Nishef1/ktest/internal/smartproxy"
)

type autoConnectState struct {
	Stage    string                      `json:"stage"`
	Message  string                      `json:"message"`
	Winner   string                      `json:"winner"`
	RecipeID string                      `json:"recipe_id,omitempty"`
	Reason   string                      `json:"reason,omitempty"`
	Firewall string                      `json:"firewall,omitempty"`
	Recipe   autoconnect.CandidateRecipe `json:"-"`
	StoreDir string                      `json:"-"`
}

var (
	autoStateMu  sync.Mutex
	autoState    autoConnectState
	autoProfiles = autoconnect.NewClassifierCache(autoconnect.DefaultClassifierCacheTTL)
	autoMemStore = autoconnect.NewStore("")
	autoWatchdog *autoconnect.Watchdog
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

func recordAutoConnectResult(res autoconnect.Result) {
	autoStateMu.Lock()
	autoState.Stage = string(autoconnect.StageConnected)
	autoState.Message = "Connected via " + res.Recipe.Label
	autoState.Winner = res.Recipe.Label
	autoState.RecipeID = res.Recipe.ID
	autoState.Reason = res.Recipe.Reason
	autoState.Firewall = res.Profile.Label
	autoState.Recipe = res.Recipe
	autoWatchdog = autoconnect.NewWatchdog(res.Recipe)
	autoStateMu.Unlock()
}

func newMobileAutoEngine() *autoconnect.Engine {
	return &autoconnect.Engine{
		Store:    activeAutoStore(),
		Profiles: autoProfiles,
		Ladder:   smartproxy.DefaultEscalationLadder,
		Classifier: func(ctx context.Context) pathdiag.FirewallProfile {
			return pathdiag.ClassifyFirewall(ctx, pathdiag.DefaultFirewallProber{})
		},
		Dialer: func(ctx context.Context, _ autoconnect.CandidateRecipe) error {
			return ctx.Err()
		},
		UploadProbe: func(ctx context.Context, _ autoconnect.CandidateRecipe) egresscheck.UploadProbeResult {
			return egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, Detail: "ready"}
		},
		OnEvent: recordAutoConnectEvent,
	}
}

// AutoConnectStatus returns the live closed-loop auto-connect stage, winning
// technique badge, and detected firewall label as JSON for Android UI polling.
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

// ReprobeRoute forces a fresh firewall classification and picks the best
// ranked candidate for the active Android network.
func ReprobeRoute() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	engine := newMobileAutoEngine()
	res, err := engine.Connect(ctx, currentRouteNetworkToken(), true)
	if err != nil {
		return "", err
	}
	recordAutoConnectResult(res)
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ForceSwitchRoute penalizes the active winning recipe (in EscalationLadder
// and persistent winner cache) and rotates to the next healthy candidate.
func ForceSwitchRoute() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	autoStateMu.Lock()
	failed := autoState.Recipe
	autoStateMu.Unlock()
	engine := newMobileAutoEngine()
	res, err := engine.Rotate(ctx, currentRouteNetworkToken(), failed)
	if err != nil {
		return "", err
	}
	recordAutoConnectResult(res)
	raw, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func classifyForActiveNetwork(ctx context.Context) pathdiag.FirewallProfile {
	netKey := currentRouteNetworkToken()
	if cached, ok := autoProfiles.Get(netKey); ok {
		return cached
	}
	recordAutoConnectEvent(autoconnect.Event{
		Stage:   autoconnect.StageClassifying,
		Message: "Classifying firewall…",
		At:      time.Now(),
	})
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	fw := pathdiag.ClassifyFirewall(cctx, pathdiag.DefaultFirewallProber{})
	if netKey != "" {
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
// detected firewall traits and EscalationLadder stall penalties.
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
		// Clear any stale penalty for this winning profile label.
		_ = activeAutoStore().RecordWinner(currentRouteNetworkToken(), autoconnect.CandidateRecipe{
			ID: p.Label, Label: p.Label, Kind: "aether", Method: p.Method(),
		}, pathdiag.FirewallProfile{Label: autoState.Firewall})
	}
	autoStateMu.Lock()
	autoState.Stage = string(autoconnect.StageConnected)
	autoState.Winner = p.Label
	autoState.RecipeID = p.Label
	autoState.Message = "Connected via " + p.Label
	if autoState.Firewall != "" {
		autoState.Reason = "selected for " + autoState.Firewall
	}
	autoStateMu.Unlock()
	return nil
}
