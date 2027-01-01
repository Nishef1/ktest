package serverlist

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func wgPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}

func TestWireGuardFileAndLinkMeanTheSame(t *testing.T) {
	secret, _ := wgPair(t)
	_, public := wgPair(t)
	file := "[Interface]\r\n# Name = Home\r\nPrivateKey = " + secret + "\r\nAddress = 10.7.0.2/24, fd00::2/64\r\nDNS = 1.1.1.1\r\nMTU = 1380\r\n\r\n[Peer]\r\nPublicKey = " + public + "\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = 203.0.113.5:51820\r\nPersistentKeepalive = 25\r\n"
	servers, skipped, err := ReadText(file)
	if err != nil || skipped != 0 || len(servers) != 1 {
		t.Fatal(servers, skipped, err)
	}
	s := servers[0]
	if s.Secret != secret || s.PublicKey != public || strings.Join(s.Local, ",") != "10.7.0.2/32,fd00::2/128" || s.MTU != 1380 || s.KeepAlive != 25 || s.Port != 51820 || s.Title() != "Home" || s.Detail() != "WireGuard" {
		t.Fatalf("%+v", s)
	}
	again, err := ParseLink(s.Link)
	if err != nil || again.ID != s.ID {
		t.Fatal(again, err)
	}
	raw, err := Config([]Server{s}, []int{1080}, Options{})
	if err != nil || !json.Valid(raw) || !strings.Contains(string(raw), `"endpoint":"203.0.113.5:51820"`) {
		t.Fatal(string(raw), err)
	}
	for _, bad := range []string{
		strings.Replace(file, "MTU = 1380", "HeaderProtectionKey = "+secret, 1),
		strings.Replace(file, "Address = 10.7.0.2/24, fd00::2/64", "", 1),
		strings.Replace(file, secret, "short", 1),
		file + "[Peer]\nPublicKey = " + public + "\n",
	} {
		if got, _, err := ReadText(bad); err == nil {
			t.Fatalf("accepted %+v", got)
		}
	}
}

func TestSSHLinks(t *testing.T) {
	link, err := SSHLink("Box", "203.0.113.9", 0, "root", "p@ss:w/rd", "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseLink(link)
	if err != nil || s.User != "root" || s.Secret != "p@ss:w/rd" || s.Port != 22 || s.Title() != "Box" || s.Detail() != "SSH" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{"ssh://root@203.0.113.9", "ssh://:x@203.0.113.9", "ssh://a:b@h:22?hostkey=nope", "ssh://a@h?key=" + base64.RawURLEncoding.EncodeToString([]byte("hello"))} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestIKEv2Links(t *testing.T) {
	ca := "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----"
	link, err := IKEv2Link("Office", "vpn.example", "me", "p@ss", "", "me@x", ca)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseLink(link)
	if err != nil || s.User != "me" || s.Secret != "p@ss" || s.Identity != "me@x" || strings.TrimSpace(s.Certificate) != ca || s.Detail() != "IKEv2" {
		t.Fatalf("%+v %v", s, err)
	}
	if link, err = IKEv2Link("", "vpn.example", "", "", "shared key", "", ""); err != nil {
		t.Fatal(err)
	}
	if s, err = ParseLink(link); err != nil || s.PreShared != "shared key" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := IKEv2Link("", "vpn.example", "me", "", "", "", ""); err == nil {
		t.Fatal("a missing password was accepted")
	}
	list := List{Groups: []Group{{ID: ManualGroup, Links: []string{link, "trojan://a@one.example:443#One"}}}}
	if err := list.SetVia(s.ID, "mode:fast"); err == nil {
		t.Fatal("IKEv2 joined a chain")
	}
}

func TestChains(t *testing.T) {
	secret, public := wgPair(t)
	links := []string{
		"trojan://a@one.example:443#One", "trojan://b@two.example:443#Two", "ssh://u:p@three.example#Three",
		"wireguard://" + strings.ReplaceAll(secret, "/", "%2F") + "@203.0.113.5:51820?address=10.0.0.2&publickey=" + strings.ReplaceAll(strings.ReplaceAll(public, "+", "%2B"), "/", "%2F") + "#Four",
	}
	list := List{Groups: []Group{{ID: ManualGroup, Links: links}}}
	var ids []string
	for _, link := range links {
		s, err := ParseLink(link)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID)
	}
	if err := list.SetVia(ids[0], ids[1]); err != nil {
		t.Fatal(err)
	}
	if err := list.SetVia(ids[1], ids[0]); err == nil || list.Via[ids[1]] != "" {
		t.Fatal("a circle was accepted")
	}
	if err := list.SetVia(ids[3], ids[2]); err == nil || list.Via[ids[3]] != "" {
		t.Fatal("WireGuard over SSH was accepted")
	}
	if err := list.SetVia(ids[3], ids[1]); err != nil {
		t.Fatal(err)
	}
	if err := list.SetVia(ids[1], ids[2]); err == nil || list.Via[ids[1]] != "" {
		t.Fatal("WireGuard ended up over SSH")
	}
	if err := list.SetVia(ids[3], ""); err != nil {
		t.Fatal(err)
	}
	if err := list.SetVia(ids[1], "mode:psiphon"); err != nil {
		t.Fatal(err)
	}
	chain, err := list.Chain(ids[0])
	if err != nil || len(chain.Servers) != 2 || chain.Mode != "psiphon" || chain.Method != "auto" {
		t.Fatalf("%+v %v", chain, err)
	}
	if err := list.SetVia(MozillaHop, ids[2]); err != nil {
		t.Fatal(err)
	}
	if err := list.SetVia(MozillaHop, "mode:tor"); err == nil || list.Via[MozillaHop] != ids[2] {
		t.Fatal(list.Via, err)
	}
	if err := list.SetVia(ids[2], "mode:nothing"); err == nil {
		t.Fatal("an unknown connection was accepted")
	}
	list.RemoveServer(ManualGroup, ids[1])
	if _, err := list.Chain(ids[0]); err == nil {
		t.Fatal("a chain with a missing server must not turn into a direct connection")
	}
}
