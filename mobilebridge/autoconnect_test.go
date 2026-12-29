package mobilebridge

import (
	"context"
	"encoding/json"
	"testing"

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
