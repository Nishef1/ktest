package coresettings

import (
	"strings"
	"testing"
)

func TestEmptyInputGivesDefaults(t *testing.T) {
	s, err := Parse("")
	if err != nil || s != Default() {
		t.Fatalf("%+v, %v", s, err)
	}
	if s.LAN || s.TrustDevice || s.DirectServer() != "" {
		t.Fatal("a fresh install shares the proxy, trusts extra certificates or changes direct DNS")
	}
}

func TestInvalidSettingsAreRejected(t *testing.T) {
	for raw, want := range map[string]string{
		`{"mux_concurrency":0}`:                     "multiplexing",
		`{"fragment_length":"90-10"}`:               "fragment length",
		`{"fragment_interval":"a"}`:                 "fragment interval",
		`{"fragment_packets":"all"}`:                "fragment packets",
		`{"log_level":"loud"}`:                      "log level",
		`{"domain_resolution":"maybe"}`:             "domain resolution",
		`{"lan_port":80}`:                           "LAN sharing port",
		`{"lan":true,"lan_auth":true}`:              "username",
		`{"direct_dns":"dns.example.com"}`:          "direct DNS",
		`{"local_dns":true,"local_dns_server":"x"}`: "local DNS",
		`{"hosts":"example.com"}`:                   "domain:address",
		`{"hosts":"example.com:other.com"}`:         "address",
		`{"hosts":"1.2.3.4:1.2.3.4"}`:               "domain:address",
		`[]`:                                        "not valid",
	} {
		if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestHostsAcceptBothFamiliesAndRepeatedNames(t *testing.T) {
	hosts, err := ParseHosts("Example.com:192.0.2.1, example.com:2001:db8::1\nother.test:[2001:db8::2]")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts["example.com"]) != 2 || hosts["other.test"][0].String() != "2001:db8::2" {
		t.Fatalf("%v", hosts)
	}
}

func TestLocalDNSWinsOverDirectDNS(t *testing.T) {
	s, err := Parse(`{"direct_dns":"1.1.1.1","local_dns":true,"local_dns_server":"178.22.122.100"}`)
	if err != nil || s.DirectServer() != "178.22.122.100:53" {
		t.Fatalf("%q, %v", s.DirectServer(), err)
	}
	s.LocalDNS = false
	if s.DirectServer() != "1.1.1.1:53" {
		t.Fatal(s.DirectServer())
	}
}
