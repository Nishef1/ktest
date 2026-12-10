// Package splitpreset contains offline, opt-in routing presets shared by clients.
package splitpreset

import "strings"

// IranDomains returns a conservative, hand-reviewed starter list, not an
// assertion about current IP geolocation. Never infer direct access from a
// shared CDN IP, and never download routing rules on the connection path.
// Non-ir names are Iranian services, documented in docs/SPLIT_TUNNELING.md.
func IranDomains(custom string, enabled bool) string {
	if !enabled {
		return custom
	}
	rules := []string{"*.ir"}
	for _, name := range []string{
		"digikala.com", "torob.com", "neshan.org", "sheypoor.com",
		"zarinpal.com", "okala.com", "alopeyk.com", "quera.org",
	} {
		rules = append(rules, name, "*."+name)
	}
	if strings.TrimSpace(custom) != "" {
		rules = append(rules, custom)
	}
	return strings.Join(rules, ",")
}
