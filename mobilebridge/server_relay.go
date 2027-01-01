package mobilebridge

import (
	"net/netip"
	"slices"

	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/wgrelay"
)

const warpPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

type wireGuardRelays []*wgrelay.Relay

func (relays wireGuardRelays) close() {
	for _, relay := range relays {
		relay.Close()
	}
}

func relayWireGuard(entries []serverlist.Entry, addresses map[string][]netip.Addr, techniques map[string]serverlist.Technique) ([]serverlist.Entry, wireGuardRelays, error) {
	out, relays := slices.Clone(entries), wireGuardRelays{}
	for i, entry := range out {
		if entry.Upstream != "" || len(entry.Servers) == 0 {
			continue
		}
		last := len(entry.Servers) - 1
		server := entry.Servers[last]
		if server.Protocol != "wireguard" {
			continue
		}
		address, err := netip.ParseAddr(server.Address)
		if err != nil {
			found := addresses[server.Address]
			if len(found) == 0 {
				continue
			}
			address = found[0]
		}
		if address.IsLoopback() {
			continue
		}
		technique := techniques[server.ID]
		rotate := technique == serverlist.TechniqueRotate && server.PublicKey != warpPublicKey
		relay, err := wgrelay.Start(netip.AddrPortFrom(address, uint16(server.Port)), technique != serverlist.TechniquePlain, rotate)
		if err != nil {
			relays.close()
			return nil, nil, err
		}
		relays = append(relays, relay)
		out[i].Servers = slices.Clone(entry.Servers)
		out[i].Servers[last].Address = "127.0.0.1"
		out[i].Servers[last].Port = relay.Port()
		out[i].Servers[last].Relayed = true
	}
	return out, relays, nil
}
