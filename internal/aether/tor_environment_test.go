package aether

import "testing"

func TestOnlyAndroidTorSkipsTheCoreFilePermissionCheck(t *testing.T) {
	if got := torEnvironment("android", []string{"--tor-only"}); len(got) != 1 || got[0] != "FS_MISTRUST_DISABLE_PERMISSIONS_CHECKS=true" {
		t.Fatalf("Android Tor got %v", got)
	}
	for _, c := range []struct {
		goos string
		args []string
	}{{"android", []string{"--masque"}}, {"windows", []string{"--tor-only"}}, {"linux", []string{"--tor-only"}}} {
		if got := torEnvironment(c.goos, c.args); got != nil {
			t.Fatalf("%s %v got %v", c.goos, c.args, got)
		}
	}
}
