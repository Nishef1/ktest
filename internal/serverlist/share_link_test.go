package serverlist

import "testing"

func TestTheLinkSharedFromAPhoneIsAServer(t *testing.T) {
	for link, want := range map[string]Server{
		"socks://Og==@192.168.1.5:10880#KTest":   {User: "", Secret: ""},
		"socks://YTo%2FPz8=@10.0.0.1:2000#KTest": {User: "a", Secret: "???"},
	} {
		got, err := parseSOCKS(link)
		if err != nil || got.Protocol != "socks" || got.Name != "KTest" || got.User != want.User || got.Secret != want.Secret {
			t.Fatalf("%s: %+v %v", link, got, err)
		}
	}
}
