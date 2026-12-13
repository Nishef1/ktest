package systemtun

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type RuleTargets struct {
	Apps    []string `json:"apps,omitempty"`
	Domains []string `json:"domains,omitempty"`
	CIDRs   []string `json:"cidrs,omitempty"`
}

type RoutingRules struct {
	Tunnel  RuleTargets `json:"tunnel,omitempty"`
	Block   RuleTargets `json:"block,omitempty"`
	Default string      `json:"default,omitempty"`
}

func ParseRoutingRules(raw string) (RoutingRules, error) {
	var r RoutingRules
	if strings.TrimSpace(raw) == "" {
		return r, nil
	}
	if len(raw) > 128*1024 || !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return r, errors.New("invalid routing rules")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	if !json.Valid([]byte(raw)) {
		return r, errors.New("invalid routing JSON")
	}
	return r, nil
}

func (r RoutingRules) Validate(apps, domains, cidrs []string) error {
	switch r.Default {
	case "", "tunnel", "direct", "block":
	default:
		return errors.New("default route must be tunnel, direct or block")
	}
	seen := map[string]string{}
	for _, item := range []struct {
		mode  string
		rules RuleTargets
	}{
		{"direct", RuleTargets{apps, domains, cidrs}},
		{"tunnel", r.Tunnel},
		{"block", r.Block},
	} {
		if err := ValidateBypass(item.rules.Apps, item.rules.Domains, item.rules.CIDRs); err != nil {
			return err
		}
		for kind, values := range [][]string{item.rules.Apps, item.rules.Domains, item.rules.CIDRs} {
			for _, value := range values {
				key := fmt.Sprintf("%d:%s", kind, strings.ToLower(value))
				if owner := seen[key]; owner != "" && owner != item.mode {
					return fmt.Errorf("%s belongs to both %s and %s; remove it from one mode", value, owner, item.mode)
				}
				seen[key] = item.mode
			}
		}
	}
	return nil
}

func routingRules(targets RuleTargets, action, outbound string, udp bool) []any {
	var exact, suffix []string
	for _, domain := range targets.Domains {
		if strings.HasPrefix(domain, "*.") {
			suffix = append(suffix, strings.TrimPrefix(domain, "*"))
		} else {
			exact = append(exact, domain)
		}
	}
	var out []any
	for _, entry := range []struct {
		key    string
		values []string
	}{
		{"process_path", targets.Apps},
		{"domain", exact},
		{"domain_suffix", suffix},
		{"ip_cidr", targets.CIDRs},
	} {
		if len(entry.values) == 0 {
			continue
		}
		if action == "route" {
			if !udp {
				out = append(out, map[string]any{entry.key: entry.values, "network": "udp", "action": "reject", "method": "default", "no_drop": true})
			}
			out = append(out, map[string]any{entry.key: entry.values, "action": action, "outbound": outbound})
		} else {
			out = append(out, map[string]any{entry.key: entry.values, "action": action, "method": "drop"})
		}
	}
	return out
}
