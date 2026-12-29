package mobilebridge

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Nishef1/ktest/internal/pathdiag"
)

// ClassifyFirewall runs the bounded (~3-5s) firewall auto-classifier and
// returns the JSON-encoded FirewallProfile for Android Diagnostics / Auto-Connect.
func ClassifyFirewall() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	profile := pathdiag.ClassifyFirewall(ctx, pathdiag.DefaultFirewallProber{})
	raw, err := json.Marshal(profile)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
