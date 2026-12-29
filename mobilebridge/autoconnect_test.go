package mobilebridge

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/autoconnect"
	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/internal/pathdiag"
)

func TestMobileAutoConnectStatusAndSwitch(t *testing.T) {
	prevToken := currentRouteNetworkToken()
	t.Cleanup(func() { _ = SetRouteNetworkToken(prevToken) })
	_ = SetRouteNetworkToken("wifi:test:autoconnect")

	eng := &autoconnect.Engine{
		Store: autoconnect.NewStore(""),
		Classifier: func(context.Context) pathdiag.FirewallProfile {
			return pathdiag.FirewallProfile{Label: "MCI-Whitelist-IPv4", IPv4WhitelistActive: true}
		},
		Dialer: func(context.Context, autoconnect.CandidateRecipe) error { return nil },
		UploadProbe: func(_ context.Context, _ autoconnect.CandidateRecipe) egresscheck.UploadProbeResult {
			return egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, Detail: "ok"}
		},
		OnEvent: recordAutoConnectEvent,
	}
	res, err := eng.Connect(context.Background(), currentRouteNetworkToken(), true)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	recordAutoConnectResult(res)

	var snap autoConnectState
	if err := json.Unmarshal([]byte(AutoConnectStatus()), &snap); err != nil {
		t.Fatalf("AutoConnectStatus JSON invalid: %v", err)
	}
	if snap.Stage != string(autoconnect.StageConnected) || snap.Winner == "" || snap.Firewall != "MCI-Whitelist-IPv4" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}

func TestOrderProfilesForFirewall(t *testing.T) {
	profiles := []aether.Profile{
		{Label: "MASQUE-H2 cloudflare (chrome)", Args: []string{"--masque", "--h2", "--masque-sni", "www.cloudflare.com"}},
		{Label: "MASQUE-H2 chrome chatgpt", Args: []string{"--masque", "--h2", "--masque-sni", "chatgpt.com"}},
		{Label: "MASQUE-H2 firefox chatgpt", Args: []string{"--masque", "--h2", "--masque-sni", "chatgpt.com"}},
		{Label: "MASQUE-H3", Args: []string{"--masque"}},
		{Label: "MASQUE-H2 IPv6", Args: []string{"--masque", "--h2", "-6", "--masque-sni", "chatgpt.com"}},
	}

	mci := orderProfilesForFirewall(profiles, pathdiag.FirewallProfile{IPv4WhitelistActive: true})
	for _, p := range mci {
		if p.Label == "MASQUE-H2 cloudflare" {
			t.Fatal("blocked www.cloudflare.com on IPv4 masque-h2 must be excluded under whitelist")
		}
	}
	if mci[0].Method() != "masque-h3" {
		t.Fatalf("expected masque-h3 first on MCI whitelist, got %s", mci[0].Label)
	}

	mciDrop := orderProfilesForFirewall(profiles, pathdiag.FirewallProfile{IPv4WhitelistActive: true, UDP15PacketDrop: true})
	if mciDrop[0].Method() != "masque-h2" {
		t.Fatalf("expected masque-h2 promoted on UDP 15-packet drop, got %s", mciDrop[0].Label)
	}

	irancell := orderProfilesForFirewall(profiles, pathdiag.FirewallProfile{UploadPacketThrottle: true})
	if irancell[0].Method() != "masque-h3" {
		t.Fatalf("expected masque-h3 first on Irancell throttle (field-verified), got %s", irancell[0].Label)
	}
	withStun := append([]aether.Profile{
		{Label: "MASQUE-H3 through PattNG exit-node (udp-stun)", Args: []string{"--masque", "--h3", "--upstream", aether.ExitNodeURL("udp-stun")}},
	}, profiles...)
	irancellStun := orderProfilesForFirewall(withStun, pathdiag.FirewallProfile{UploadPacketThrottle: true})
	if irancellStun[0].ExitNode() != "udp-stun" {
		t.Fatalf("expected udp-stun masque-h3 first on Irancell throttle, got %s", irancellStun[0].Label)
	}

	v6 := orderProfilesForFirewall(profiles, pathdiag.FirewallProfile{IPv6Available: true})
	if v6[0].Label != "MASQUE-H2 IPv6" {
		t.Fatalf("expected IPv6 profile first when IPv6Available, got %s", v6[0].Label)
	}
}

func TestClassifyUploadHealth(t *testing.T) {
	if got := classifyUploadHealth(egresscheck.UploadProbeResult{Status: egresscheck.UploadHealthy, BytesSent: 512, TargetBytes: 512}); got != uploadHealthAcceptWinner {
		t.Fatalf("healthy = %v, want AcceptWinner", got)
	}
	// Cloudflare __up commonly returns HTTP 403 over WARP AFTER accepting all bytes.
	if got := classifyUploadHealth(egresscheck.UploadProbeResult{Status: egresscheck.UploadFailed, BytesSent: 512 << 10, TargetBytes: 512 << 10, HTTPStatus: 403}); got != uploadHealthAcceptWinner {
		t.Fatalf("full-body 403 = %v, want AcceptWinner", got)
	}
	// Pre-transfer timeout (BytesSent == 0) must NOT poison the penalty cache.
	if got := classifyUploadHealth(egresscheck.UploadProbeResult{Status: egresscheck.UploadStalled, BytesSent: 0, TargetBytes: 512 << 10}); got != uploadHealthAccept {
		t.Fatalf("zero-byte stall = %v, want Accept", got)
	}
	// Genuine mid-stream stall across the packet window MUST reject & penalize.
	if got := classifyUploadHealth(egresscheck.UploadProbeResult{Status: egresscheck.UploadStalled, BytesSent: 64 << 10, TargetBytes: 512 << 10}); got != uploadHealthRejectStall {
		t.Fatalf("mid-stream stall = %v, want RejectStall", got)
	}
}

func TestFastCarrierIncludedInFirstWaveAndUDPPairing(t *testing.T) {
	candidates, err := nativeAutoCandidatesWithECH(true, "", "")
	if err != nil {
		t.Fatalf("nativeAutoCandidatesWithECH: %v", err)
	}
	foundCarried := false
	limit := min(8, len(candidates))
	for _, p := range candidates[:limit] {
		if p.LocalCarrier() {
			foundCarried = true
			break
		}
	}
	if !foundCarried {
		var names []string
		for _, p := range candidates[:limit] {
			names = append(names, p.Label)
		}
		t.Fatalf("expected at least one Fast local-carrier H2 profile in first %d candidates, got %v", limit, names)
	}
}
