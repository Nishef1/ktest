package tlsshape

import "strings"

type Fingerprint struct {
	Name    string
	Title   string
	Ciphers string
	Grease  bool
	ids     []uint16
}

const (
	None       = "none"
	Chrome     = "chrome"
	Firefox    = "firefox"
	SemiPython = "semi-python"
	Go         = "go"
)

var Fingerprints = []Fingerprint{
	{Name: Chrome, Title: "Chrome", Ciphers: "ALL:!aPSK:!ECDSA+SHA1:!3DES", Grease: true,
		ids: []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}},
	{Name: Firefox, Title: "Firefox",
		Ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" +
			"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:" +
			"AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
		ids: []uint16{0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}},
	{Name: SemiPython, Title: "Semi-Python",
		Ciphers: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
			"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:" +
			"ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256",
		ids: []uint16{0xc02c, 0xc030, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc00a, 0xc014, 0xc023, 0xc027}},
	{Name: Go, Title: "Go",
		Ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" +
			"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:" +
			"ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA",
		ids: []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014}},
}

func FingerprintByName(name string) (Fingerprint, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == None {
		f := Fingerprints[0]
		f.Name, f.Title = None, "None (core default)"
		return f, true
	}
	for _, f := range Fingerprints {
		if f.Name == name {
			return f, true
		}
	}
	return Fingerprint{}, false
}

func FingerprintName(ciphers string) (string, bool) {
	for _, f := range Fingerprints {
		if f.Ciphers == ciphers {
			return f.Name, true
		}
	}
	return "", false
}

func (f Fingerprint) Args() []string {
	if f.Name == None || f.Name == Chrome || f.Name == "" {
		return nil
	}
	args := []string{"--tls-ciphers", f.Ciphers}
	if !f.Grease {
		args = append(args, "--disable-grease")
	}
	return args
}

func fingerprintOfArgs(ciphers string) string {
	if ciphers == "" {
		return Chrome
	}
	for _, f := range Fingerprints {
		if f.Ciphers == ciphers {
			return f.Name
		}
	}
	return "custom"
}
