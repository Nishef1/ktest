package revive

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// The upstream Serverless-for-Iran v68 subscription is GPL-3.0 config data.
// Source: patterniha/Serverless-for-Iran at 0dd80f979ef687c26903bc046faea59bde7d1eb2.
// Pinned Git blob: db2c88e196a9fb271b80bd6b18845cb059536093.
//
//go:embed subscription-v68.json
var pinnedServerlessV68 []byte

// SelectPinnedProfileOnPort selects a published A/B/OOB profile and forces
// its only SOCKS/HTTP inbound onto loopback, without changing its routing.
func SelectPinnedProfileOnPort(variant string, port int) ([]byte, error) {
	return SelectProfileOnPort(pinnedServerlessV68, variant, "", port)
}

// VerifyPinnedSubscriptionFile requires byte-identical bundled data. The
// running profile is selected from the compiled-in bytes, not this file.
func VerifyPinnedSubscriptionFile(path string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read pinned Serverless subscription: %w", err)
	}
	if !bytes.Equal(content, pinnedServerlessV68) {
		return errors.New("Serverless profile differs from the pinned upstream v68")
	}
	return nil
}

// SelectPinnedProfileForFamily preserves the vetted source subscription;
// in single-family mode the Go proxy supplies already validated numeric
// destinations. Xray must not replace them with SNI names or CDN redirects.
func SelectPinnedProfileForFamily(variant string, port int, family string) ([]byte, error) {
	payload, err := SelectPinnedProfileOnPort(variant, port)
	if err != nil {
		return nil, err
	}
	return constrainProfileFamily(payload, family)
}

// TunProfile replaces the one pinned mixed listener with a TUN inbound.
// The VPN process owns DNS and FakeDNS in the same Xray instance as its
// packet ingress. The separate loopback proxy keeps its own listener and DNS.
// Never use this for single-family profiles: Go enforces those numerically.
func TunProfile(payload []byte, mtu int) ([]byte, error) {
	if mtu < 1280 || mtu > 9000 {
		return nil, errors.New("invalid Serverless TUN MTU")
	}
	var root map[string]any
	if err := json.Unmarshal(payload, &root); err != nil {
		return nil, err
	}
	inbounds, ok := root["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		return nil, errors.New("expected one pinned Serverless inbound")
	}
	inbound, ok := inbounds[0].(map[string]any)
	if !ok || inbound["protocol"] != "mixed" || inbound["tag"] != "mixed-in" {
		return nil, errors.New("unexpected pinned Serverless inbound")
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok || dns["queryStrategy"] != "UseSystem" {
		return nil, errors.New("native Serverless TUN requires dual-stack DNS policy")
	}
	// Preserve the original tag and exact sniffing configuration, including
	// FakeDNS recovery, rather than adding another DNS or routing policy.
	sniffing, ok := inbound["sniffing"].(map[string]any)
	if !ok || sniffing["enabled"] != true || sniffing["routeOnly"] != false {
		return nil, errors.New("unexpected Serverless sniffing policy")
	}
	root["inbounds"] = []any{map[string]any{
		"tag": "mixed-in", "protocol": "tun",
		"settings": map[string]any{"name": "ktest-serverless", "mtu": mtu},
		"sniffing": sniffing,
	}}
	return json.MarshalIndent(root, "", "  ")
}

func constrainProfileFamily(payload []byte, family string) ([]byte, error) {
	if family == "" || family == "both" {
		return payload, nil
	}
	if family != "ipv4" && family != "ipv6" {
		return nil, errors.New("invalid Serverless destination family")
	}
	var config map[string]any
	if err := json.Unmarshal(payload, &config); err != nil {
		return nil, err
	}
	inbounds, ok := config["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		return nil, errors.New("expected one pinned Serverless inbound")
	}
	inbound, ok := inbounds[0].(map[string]any)
	if !ok {
		return nil, errors.New("invalid Serverless inbound")
	}
	if sniffing, ok := inbound["sniffing"].(map[string]any); ok {
		sniffing["routeOnly"] = true
		// FakeDNS destination replacement is incompatible with a numeric-only inlet.
		if overrides, ok := sniffing["destOverride"].([]any); ok {
			filtered := make([]any, 0, len(overrides))
			for _, item := range overrides {
				if item != "fakedns" {
					filtered = append(filtered, item)
				}
			}
			sniffing["destOverride"] = filtered
		}
	}
	// Numeric destination enforcement cannot operate on fake DNS addresses.
	// Keep the original real DNS chain but remove its fake-IP server.
	if dns, ok := config["dns"].(map[string]any); ok {
		dns["queryStrategy"] = "UseIPv4"
		if family == "ipv6" {
			dns["queryStrategy"] = "UseIPv6"
		}
		if servers, ok := dns["servers"].([]any); ok {
			filtered := make([]any, 0, len(servers))
			for _, item := range servers {
				if server, ok := item.(map[string]any); ok && server["address"] == "fakedns" {
					continue
				}
				filtered = append(filtered, item)
			}
			dns["servers"] = filtered
		}
	}
	outbounds, ok := config["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return nil, errors.New("missing Serverless outbounds")
	}
	for _, item := range outbounds {
		outbound, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("invalid Serverless outbound")
		}
		if settings, ok := outbound["settings"].(map[string]any); ok {
			// A direct CDN redirect can re-resolve to the opposite family.
			// Preserve the numeric application destination instead.
			delete(settings, "redirect")
		}
	}
	return json.MarshalIndent(config, "", "  ")
}
