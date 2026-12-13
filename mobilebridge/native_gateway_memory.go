package mobilebridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/pelletier/go-toml/v2"
)

type gatewayRing struct {
	Peer    string   `toml:"peer" json:"peer"`
	Profile string   `toml:"profile" json:"profile"`
	Carrier string   `toml:"carrier" json:"carrier"`
	Recent  []string `toml:"recent" json:"recent"`
}

type verifiedGatewayRing struct {
	Key     string      `json:"key"`
	Checked time.Time   `json:"checked"`
	Ring    gatewayRing `json:"ring"`
}

type nativeGatewayMemory struct {
	key, live, saved, carrier string
	ipv6                      bool
}

// Only sequential launchers swap core-owned lastconn files.
func gatewayMemoryFor(o nativeOptions, p aether.Profile) *nativeGatewayMemory {
	if o.identityChecks == nil || p.Has("--peer") || p.Has("--wg-peer") || p.Has("--dual") || p.Has("--ip") {
		return nil
	}
	transport := p.Transport()
	identity := "masque"
	switch transport {
	case "masque-h2", "masque-h3":
	case "wireguard":
		identity = "wg"
	default:
		return nil
	}
	key := sharedOuterHistoryKey(o)
	if key == "" {
		return nil
	}
	path := filepath.Join(o.stateDir, identity+".toml")
	if aether.CheckIdentity(path, identity) != nil {
		return nil
	}
	raw, err := readBoundedCache(path, 64<<10)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(raw)
	key += "|" + hex.EncodeToString(digest[:])
	family, route := "v4", "direct"
	if p.Has("-6") {
		family = "v6"
	}
	if p.ExitNode() != "" {
		route = "mask"
	} else if p.LocalCarrier() || (p.ChainFlag() != "" && o.carrier != "" && transport == "masque-h2") {
		route = "fast"
	}
	return &nativeGatewayMemory{
		key: key, live: filepath.Join(o.stateDir, identity+"-lastconn.toml"),
		saved:   filepath.Join(o.stateDir, "verified-gateway-"+transport+"-"+family+"-"+route+".json"),
		carrier: transport, ipv6: p.Has("-6"),
	}
}

func (m *nativeGatewayMemory) sanitize(r gatewayRing) (gatewayRing, bool) {
	out := gatewayRing{Carrier: m.carrier, Profile: r.Profile}
	if (r.Carrier != "" && r.Carrier != m.carrier) || len(r.Profile) > 64 {
		return out, false
	}
	seen := make(map[netip.AddrPort]bool)
	for _, raw := range append([]string{r.Peer}, r.Recent...) {
		a, err := netip.ParseAddrPort(raw)
		if err != nil || a.Port() == 0 {
			continue
		}
		ip := a.Addr().Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.Is6() != m.ipv6 {
			continue
		}
		a = netip.AddrPortFrom(ip, a.Port())
		if seen[a] {
			continue
		}
		seen[a] = true
		out.Recent = append(out.Recent, a.String())
		if len(out.Recent) == 8 {
			break
		}
	}
	if len(out.Recent) == 0 {
		return out, false
	}
	out.Peer = out.Recent[0]
	return out, true
}

func (m *nativeGatewayMemory) readVerified() (gatewayRing, bool) {
	raw, err := readBoundedCache(m.saved, 16<<10)
	var v verifiedGatewayRing
	if err != nil || json.Unmarshal(raw, &v) != nil ||
		v.Key != m.key || time.Since(v.Checked) > 24*time.Hour || time.Until(v.Checked) > time.Minute {
		return gatewayRing{}, false
	}
	return m.sanitize(v.Ring)
}

func (m *nativeGatewayMemory) fresh() bool {
	_, ok := m.readVerified()
	return ok
}

func (m *nativeGatewayMemory) restore() {
	if r, ok := m.readVerified(); ok {
		if raw, err := toml.Marshal(r); err == nil {
			_ = writeGatewayFile(m.live, raw)
		}
		return
	}
	if data, err := toml.Marshal(gatewayRing{Carrier: m.carrier}); err == nil {
		_ = writeGatewayFile(m.live, data)
	}
}

func (m *nativeGatewayMemory) readLive() (gatewayRing, bool) {
	raw, err := readBoundedCache(m.live, 16<<10)
	var r gatewayRing
	if err != nil || toml.Unmarshal(raw, &r) != nil {
		return gatewayRing{}, false
	}
	return m.sanitize(r)
}

func (m *nativeGatewayMemory) saveVerified() {
	if ring, ok := m.readLive(); ok {
		m.saveRing(ring)
	}
}

func (m *nativeGatewayMemory) invalidate() {
	if m.fresh() {
		_ = os.Remove(m.saved)
	}
	_ = os.Remove(m.live)
}

func (m *nativeGatewayMemory) saveRing(ring gatewayRing) {
	clean, ok := m.sanitize(ring)
	if !ok {
		return
	}
	data, err := json.Marshal(verifiedGatewayRing{Key: m.key, Checked: time.Now().UTC(), Ring: clean})
	if err == nil {
		_ = writeGatewayFile(m.saved, data)
	}
}

// Check the size before allocating; also cap the read if a file changes concurrently.
func readBoundedCache(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, os.ErrInvalid
	}
	return raw, nil
}

func writeGatewayFile(path string, data []byte) error {
	if old, err := readBoundedCache(path, int64(len(data))); err == nil && string(old) == string(data) {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".gateway-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
