//go:build !android

package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/serverlist"
)

const desktopHopBudget = 4 * time.Minute

type DesktopHop struct {
	Address string
	Stop    func()
	Done    <-chan struct{}
}

type DesktopConfig struct {
	Binary  string
	AntiDPI bool
	Hop     func(ctx context.Context, mode, method string) (DesktopHop, error)
}

type DesktopServer struct {
	ID, Name, Detail, Address, Via, Protocol string
	PingMS                                   int64
	PingError                                string
}

type DesktopGroup struct {
	ID, Name, URL string
	Servers       []DesktopServer
}

type DesktopConnection struct {
	Address, Name, Detail string
	TCPOnly               bool
	Remote                []netip.Addr
	core                  *nativeCore
}

type DesktopIKEv2 struct {
	Name, Host, User, Password, Shared, Identity, Certificate string
}

func ConfigureDesktop(config DesktopConfig) error {
	settings := coresettings.Default()
	settings.AntiDPI = config.AntiDPI
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	if err := ConfigureCore(string(raw), ""); err != nil {
		return err
	}
	serverCoreBinary = func(string) (string, error) { return config.Binary, nil }
	chainHop = nil
	if config.Hop != nil {
		chainHop = func(ctx context.Context, mode, method string) (chainPart, string, error) {
			hop, err := config.Hop(ctx, mode, method)
			if err != nil {
				return chainPart{}, "", err
			}
			return chainPart{stop: hop.Stop, done: hop.Done, err: func() error { return errors.New("the first connection of the chain stopped") }}, hop.Address, nil
		}
		chainHopBudget = desktopHopBudget
	}
	return nil
}

func loadServers(dir string) (serverlist.List, error) {
	serversMu.Lock()
	defer serversMu.Unlock()
	return serverlist.Load(dir)
}

func DesktopGroups(dir string) ([]DesktopGroup, error) {
	list, err := loadServers(dir)
	if err != nil {
		return nil, err
	}
	var out []DesktopGroup
	for _, group := range list.Groups {
		view := DesktopGroup{ID: group.ID, Name: group.Name, URL: group.URL}
		for _, server := range group.Servers() {
			view.Servers = append(view.Servers, DesktopServer{ID: server.ID, Name: list.Title(server), Detail: server.Detail(),
				Address: server.Address, Via: list.Via[server.ID], Protocol: server.Protocol})
		}
		out = append(out, view)
	}
	return out, nil
}

func TestDesktopServers(ctx context.Context, dir string, ids []string) (map[string]DesktopServer, error) {
	list, err := loadServers(dir)
	if err != nil {
		return nil, err
	}
	results := map[string]DesktopServer{}
	var servers []serverlist.Server
	for _, id := range ids {
		if server, ok := list.Server(id); ok {
			servers = append(servers, server)
		}
	}
	for len(servers) > 0 && ctx.Err() == nil {
		batch := servers[:min(serverBatch, len(servers))]
		servers = servers[len(batch):]
		for _, result := range measureServers(ctx, "", dir, list, batch) {
			results[result.ID] = DesktopServer{ID: result.ID, PingMS: result.MS, PingError: result.Error}
		}
	}
	return results, ctx.Err()
}

func DesktopIKEv2Server(dir, id string) (DesktopIKEv2, bool, error) {
	list, err := loadServers(dir)
	if err != nil {
		return DesktopIKEv2{}, false, err
	}
	server, ok := list.Server(id)
	if !ok || server.Protocol != "ikev2" {
		return DesktopIKEv2{}, false, nil
	}
	return DesktopIKEv2{Name: list.Title(server), Host: server.Address, User: server.User, Password: server.Secret, Shared: server.PreShared,
		Identity: server.Identity, Certificate: server.Certificate}, true, nil
}

func OfferDesktopEdges(measured []string) { knownEdges.offer(measured) }

func StartDesktopServer(ctx context.Context, dir, id string) (*DesktopConnection, error) {
	core, err := launchServerManaged(ctx, nativeOptions{method: id, privateDir: dir})
	if err != nil {
		return nil, err
	}
	name, tcpOnly := core.method, false
	if list, err := loadServers(dir); err == nil {
		if chain, err := list.Chain(core.method); err == nil {
			name = list.Title(chain.Servers[0])
			for _, server := range chain.Servers {
				tcpOnly = tcpOnly || server.Protocol == "ssh"
			}
			tcpOnly = tcpOnly || chain.Mode == "tor" || chain.Mode == "psiphon"
		}
	}
	return &DesktopConnection{Address: core.address, Name: name, Detail: core.tlsSummary, TCPOnly: tcpOnly, Remote: core.remote, core: core}, nil
}

func (c *DesktopConnection) Stop()                 { c.core.stop() }
func (c *DesktopConnection) Done() <-chan struct{} { return c.core.done }
func (c *DesktopConnection) Err() error            { return c.core.err }

func VerifyDesktopServer(ctx context.Context, address string) (ip, region string, err error) {
	checked, err := verifyOwnServer(ctx, address)
	return checked.IP, checked.Region, err
}
