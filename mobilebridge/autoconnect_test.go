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
	if irancell[0].Label != "MASQUE-H2 firefox chatgpt" {
		t.Fatalf("expected firefox masque-h2 first on Irancell throttle, got %s", irancell[0].Label)
	}

	v6 := orderProfilesForFirewall(profiles, pathdiag.FirewallProfile{IPv6Available: true})
	if v6[0].Label != "MASQUE-H2 IPv6" {
		t.Fatalf("expected IPv6 profile first when IPv6Available, got %s", v6[0].Label)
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
