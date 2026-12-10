// Package splitpreset owns the shared offline Iran Direct database.
package splitpreset

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

const Marker = "@iran-hosted-domains"

//go:embed iran-domains.txt
var bundledData string

//go:embed iran-domains.sha256
var bundledSHA string

const maxDataSize = 4 << 20

type DomainSet struct {
	names map[string]struct{}
	list  []string
	sha   string
}

var (
	bundleOnce sync.Once
	bundle     *DomainSet
	current    atomic.Pointer[DomainSet]
)

func parseDataset(raw, checksum string) (*DomainSet, error) {
	fields := strings.Fields(checksum)
	digest := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(digest[:])
	if len(raw) > maxDataSize || len(fields) == 0 || fields[0] != hash {
		return nil, errors.New("Iran dataset checksum or size invalid")
	}
	d := &DomainSet{names: make(map[string]struct{}), sha: hash}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, ".") {
			return nil, errors.New("unexpected Iran domain format")
		}
		name := strings.ToLower(strings.TrimPrefix(line, "."))
		if !validName(name) {
			return nil, fmt.Errorf("invalid Iran domain %q", name)
		}
		if _, ok := d.names[name]; !ok {
			d.names[name] = struct{}{}
			d.list = append(d.list, name)
		}
	}
	if len(d.list) < 10000 || len(d.list) > 200000 {
		return nil, errors.New("unexpected Iran domain count")
	}
	for _, name := range []string{"google.com", "youtube.com", "github.com", "cloudflare.com", "co.uk", "com.au", "co.ir"} {
		if _, ok := d.names[name]; ok {
			return nil, fmt.Errorf("unsafe Iran dataset entry: %s", name)
		}
	}
	return d, nil
}

func validName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func IranSet() *DomainSet {
	bundleOnce.Do(func() {
		var err error
		bundle, err = parseDataset(bundledData, bundledSHA)
		if err != nil {
			bundle = &DomainSet{names: map[string]struct{}{}}
		}
	})
	if d := current.Load(); d != nil {
		return d
	}
	return bundle
}

func (d *DomainSet) Matches(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if strings.HasSuffix(name, ".ir") {
		return true
	}
	for {
		if _, ok := d.names[name]; ok {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

func (d *DomainSet) Names() []string { return append([]string(nil), d.list...) }

func (d *DomainSet) Summary() string {
	if len(d.sha) < 12 {
		return ".ir only (dataset unavailable)"
	}
	return fmt.Sprintf("%d domains + .ir | SHA %s", len(d.list), d.sha[:12])
}

func IranDomains(custom string, enabled bool) string {
	if !enabled {
		return custom
	}
	if strings.TrimSpace(custom) == "" {
		return Marker
	}
	return Marker + "," + custom
}
