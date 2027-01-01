package wgunblock

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
)

const keptPeers = 500

func loadRotating(path string) []netip.AddrPort {
	var peers []netip.AddrPort
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &peers) != nil {
		return nil
	}
	return peers
}

func saveRotating(path string, peers []netip.AddrPort) error {
	if path == "" || len(peers) == 0 {
		return nil
	}
	if len(peers) > keptPeers {
		peers = peers[:keptPeers]
	}
	raw, err := json.Marshal(peers)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0600)
}
