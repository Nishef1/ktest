package revive

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// needsLegacyDNSBootstrap restricts the Google DNS preflight to old imported
// profiles. New v65 subscriptions use the upstream h2c+one resolver and must
// not wait for an unrelated 8.8.8.8 reachability test at every connection.
func needsLegacyDNSBootstrap(profile []byte) bool {
	var parsed struct {
		DNS struct {
			Servers []struct {
				Address string `json:"address"`
			} `json:"servers"`
		} `json:"dns"`
	}
	if json.Unmarshal(profile, &parsed) != nil {
		return false
	}
	for _, server := range parsed.DNS.Servers {
		if strings.EqualFold(server.Address, "https://cloudflare-dns.com/dns-query") {
			return true
		}
	}
	return false
}

// improveDNSBootstrap avoids a single hard dependency on Cloudflare DoH.
// Native DNS is used only for known reachable Google domains, not YouTube.
// Restricted domains try Google DoH and then the original Cloudflare DoH.
// This alters no routing, fragmentation, certificates or OS DNS settings.
func improveDNSBootstrap(root map[string]json.RawMessage, verifiedTransport string) error {
	raw := root["dns"]
	if len(raw) == 0 {
		return nil
	}
	var dns map[string]json.RawMessage
	if err := json.Unmarshal(raw, &dns); err != nil {
		return fmt.Errorf("invalid profile dns: %w", err)
	}
	var servers []map[string]json.RawMessage
	if err := json.Unmarshal(dns["servers"], &servers); err != nil {
		return fmt.Errorf("invalid profile dns servers: %w", err)
	}
	index := -1
	for i, server := range servers {
		var address string
		if err := json.Unmarshal(server["address"], &address); err != nil {
			continue
		}
		if strings.EqualFold(address, "https://cloudflare-dns.com/dns-query") {
			index = i
			break
		}
	}
	if index < 0 {
		return nil // an unknown DNS topology is untouched
	}
	local := map[string]any{
		"tag":     "domestic-dns",
		"address": "localhost",
		"domains": []string{
			"domain:google.com", "domain:googleapis.com",
			"domain:gstatic.com", "full:dns.google",
		},
		"skipFallback": true,
		"timeoutMs":    3500,
		"finalQuery":   true,
	}
	alternate := map[string]any{
		"tag":        "no-filter-dns",
		"address":    "https://dns.google/dns-query",
		"timeoutMs":  4500,
		"finalQuery": false,
	}
	localBytes, err := json.Marshal(local)
	if err != nil {
		return err
	}
	alternateBytes, err := json.Marshal(alternate)
	if err != nil {
		return err
	}
	var localMap, alternateMap map[string]json.RawMessage
	if err := json.Unmarshal(localBytes, &localMap); err != nil {
		return err
	}
	if err := json.Unmarshal(alternateBytes, &alternateMap); err != nil {
		return err
	}
	servers[index]["timeoutMs"] = json.RawMessage("4500")
	modified := make([]map[string]json.RawMessage, 0, len(servers)+3)
	modified = append(modified, servers[:index]...)
	modified = append(modified, localMap, alternateMap)
	// Only use plaintext as a last resort, after Google's resolver answers
	// its public DNS identity TXT query on this machine. Prefer encrypted DoH.
	if verifiedTransport == "udp" || verifiedTransport == "tcp" {
		address := "8.8.8.8"
		if verifiedTransport == "tcp" {
			address = "tcp://8.8.8.8"
		}
		plain := map[string]any{
			"tag": "domestic-dns", "address": address,
			"timeoutMs": 2500, "finalQuery": false,
		}
		b, err := json.Marshal(plain)
		if err != nil {
			return err
		}
		var server map[string]json.RawMessage
		if err := json.Unmarshal(b, &server); err != nil {
			return err
		}
		modified = append(modified, server)
	}
	modified = append(modified, servers[index:]...)
	encoded, err := json.Marshal(modified)
	if err != nil {
		return err
	}
	dns["servers"] = encoded
	encoded, err = json.Marshal(dns)
	if err != nil {
		return err
	}
	root["dns"] = encoded
	return nil
}


// WithManualDNS changes only the real upstream resolvers in the generated
// local profile. Keep the vetted FakeDNS/hosts mapping and routing; the existing
// domestic-dns tag routes numeric ordinary DNS directly, not through the
// Cloudflare-specific TLS repacking outbound. The exact result is parser-tested
// by launchAndroidServerless before starting Xray.
func WithManualDNS(payload []byte, server string) ([]byte, error) {
	host, port, err := net.SplitHostPort(server)
	number, portErr := strconv.Atoi(port)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || number < 1 || number > 65535 {
		return nil, fmt.Errorf("invalid numeric DNS server %q", server)
	}
	var root map[string]any
	if err := json.Unmarshal(payload, &root); err != nil {
		return nil, err
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("missing pinned DNS configuration")
	}
	servers, ok := dns["servers"].([]any)
	if !ok {
		return nil, fmt.Errorf("missing pinned DNS servers")
	}
	replaced := 0
	for _, entry := range servers {
		resolver, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unexpected pinned DNS server")
		}
		if resolver["address"] == "fakedns" {
			continue
		}
		resolver["address"] = host
		resolver["port"] = number
		resolver["tag"] = "domestic-dns"
		replaced++
	}
	if replaced == 0 {
		return nil, fmt.Errorf("no real DNS servers in pinned profile")
	}
	return json.MarshalIndent(root, "", "  ")
}


// WithManualFragment changes the TCP fragmentation routes of pinned A/B.
// The OOB method is a different strategy whose split boundaries are integral
// to its urgent-data operation. Never turn it into a fragment profile.
func WithManualFragment(payload []byte, variant, size, delay string, off bool) ([]byte, error) {
	if variant == "OOB" {
		return payload, nil
	}
	if variant != "A" && variant != "B" {
		return nil, fmt.Errorf("unknown Serverless fragment variant %q", variant)
	}
	if !off && (size == "" || delay == "") {
		return nil, fmt.Errorf("missing manual fragmentation range")
	}
	var root map[string]any
	if err := json.Unmarshal(payload, &root); err != nil {
		return nil, err
	}
	outbounds, ok := root["outbounds"].([]any)
	if !ok {
		return nil, fmt.Errorf("missing pinned Serverless outbounds")
	}
	changed := 0
	for _, entry := range outbounds {
		outbound, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := outbound["tag"].(string)
		if !strings.HasPrefix(tag, "tcp-fragment-tls") {
			continue
		}
		stream, ok := outbound["streamSettings"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("missing stream settings for %s", tag)
		}
		mask, ok := stream["finalmask"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("missing finalmask for %s", tag)
		}
		tcp, ok := mask["tcp"].([]any)
		if !ok {
			return nil, fmt.Errorf("missing TCP masks for %s", tag)
		}
		filtered := make([]any, 0, len(tcp)+1)
		for _, item := range tcp {
			if m, ok := item.(map[string]any); ok && m["type"] == "fragment" {
				continue
			}
			filtered = append(filtered, item)
		}
		if !off {
			filtered = append(filtered, map[string]any{
				"type": "fragment",
				"settings": map[string]any{
					"packets": "tlshello", "lengths": []string{size}, "delays": []string{delay}, "maxSplit": "0",
				},
			})
		}
		mask["tcp"] = filtered
		changed++
	}
	if changed == 0 {
		return nil, fmt.Errorf("no pinned TCP fragmentation routes")
	}
	return json.MarshalIndent(root, "", "  ")
}
