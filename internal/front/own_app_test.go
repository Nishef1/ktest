package front

import "testing"

func TestSitesWithTheirOwnAppAreRecognised(t *testing.T) {
	for _, host := range []string{"pbs.twimg.com", "video.twimg.com", "x.com", "www.instagram.com", "abs.twimg.com"} {
		if !HasOwnApp(host) {
			t.Fatalf("%s has an app", host)
		}
	}
	for _, host := range []string{"pypi.org", "notx.com", "example.com"} {
		if HasOwnApp(host) {
			t.Fatalf("%s was treated as an app site", host)
		}
	}
}
