package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/mozilla"
	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/sshtunnel"
)

var (
	hostKeysMu     sync.Mutex
	chainHop       func(ctx context.Context, mode, method string) (chainPart, string, error)
	chainHopBudget = 100 * time.Second
)

type chainRun struct {
	remote  []netip.Addr
	address string
	stop    context.CancelFunc
	done    chan struct{}
	err     error
}

type chainPart struct {
	stop func()
	done <-chan struct{}
	err  func() error
}

func (r *chainRun) close() {
	r.stop()
	<-r.done
}

func startChain(ctx context.Context, opts nativeOptions, chain serverlist.Chain) (_ *chainRun, err error) {
	var parts []chainPart
	defer func() {
		if err != nil {
			stopParts(parts)
		}
	}()
	upstream, carried := "", false
	var remote []netip.Addr
	shield := shieldedEntry(&chain)
	if shield && chain.Servers[len(chain.Servers)-1].Shield() == serverlist.ShieldHello {
		if carrier, err := startServerCarrier(ctx, opts.libraryDir, opts.privateDir); err == nil {
			parts, upstream, carried = append(parts, carrier.part()), carrier.address, true
		}
	}
	if chain.Mode != "" {
		part, address, err := startChainMode(ctx, opts, chain.Mode, chain.Method)
		if err != nil {
			return nil, err
		}
		parts, upstream = append(parts, part), address
	}
	for last := len(chain.Servers) - 1; last >= 0; {
		server := chain.Servers[last]
		if server.Protocol == "ssh" {
			tunnel, err := startSSH(ctx, opts.privateDir, server, upstream, shield && upstream == "")
			if err != nil {
				return nil, chainError(chain, server, err)
			}
			parts = append(parts, chainPart{stop: tunnel.Close, done: tunnel.Done(), err: tunnel.Err})
			upstream = tunnel.Addr
			last--
			continue
		}
		from := last
		for from > 0 && chain.Servers[from-1].Protocol != "ssh" {
			from--
		}
		core, err := startServerCore(ctx, opts.libraryDir, opts.privateDir, []serverlist.Entry{{Servers: chain.Servers[from : last+1], Upstream: upstream, Carrier: carried}}, shield)
		if err != nil {
			return nil, err
		}
		if reason := core.reasons[chain.Servers[last].ID]; reason != nil {
			core.close()
			return nil, chainError(chain, chain.Servers[last], reason)
		}
		remote = append(remote, core.remote...)
		parts = append(parts, chainPart{stop: core.close, done: core.done, err: func() error { return core.err }})
		upstream, carried = core.address(0), false
		last = from - 1
	}
	if upstream == "" {
		return nil, errors.New("an empty chain has no server")
	}
	running, cancel := context.WithCancel(context.Background())
	run := &chainRun{remote: remote, address: upstream, stop: cancel, done: make(chan struct{})}
	ended := make(chan error, len(parts))
	for _, part := range parts {
		go func() {
			<-part.done
			ended <- part.err()
		}()
	}
	go func() {
		defer close(run.done)
		select {
		case <-running.Done():
		case run.err = <-ended:
			if run.err == nil {
				run.err = errors.New("a part of this connection stopped")
			}
		}
		cancel()
		stopParts(parts)
	}()
	return run, nil
}

func stopParts(parts []chainPart) {
	for i := len(parts) - 1; i >= 0; i-- {
		parts[i].stop()
	}
}

func chainError(chain serverlist.Chain, server serverlist.Server, err error) error {
	if len(chain.Servers) > 1 {
		return fmt.Errorf("%s: %w", server.Title(), err)
	}
	return err
}

func shieldedEntry(chain *serverlist.Chain) bool {
	if len(chain.Servers) == 0 || chain.Mode != "" && chain.Mode != "fast" {
		return false
	}
	if chain.Mode == "fast" {
		chain.Mode = ""
		return true
	}
	return currentCoreSettings().AntiDPI
}

func (c *fastCarrier) part() chainPart {
	done := make(chan struct{})
	var once sync.Once
	return chainPart{stop: func() { once.Do(func() { c.stop(); close(done) }) }, done: done, err: func() error { return nil }}
}

func startChainMode(ctx context.Context, opts nativeOptions, mode, method string) (chainPart, string, error) {
	setNativeStartupDetail("server", "Starting the first connection of the chain")
	if mode == "fast" {
		carrier, err := startFastCarrier(ctx, opts.libraryDir, opts.privateDir)
		if err != nil {
			return chainPart{}, "", err
		}
		return carrier.part(), carrier.address, nil
	}
	ctx, cancel := context.WithTimeout(ctx, chainHopBudget)
	defer cancel()
	if chainHop != nil {
		part, address, err := chainHop(ctx, mode, method)
		if err != nil {
			return chainPart{}, "", fmt.Errorf("the first connection of the chain failed: %w", err)
		}
		return waitChainMode(ctx, part, address)
	}
	managed, _, carrier, err := launchSessionCore(ctx, mode, &nativeOptions{
		method: method, libraryDir: opts.libraryDir, stateDir: opts.stateDir, privateDir: opts.privateDir, direct: true,
	})
	if err != nil {
		return chainPart{}, "", fmt.Errorf("the first connection of the chain failed: %w", err)
	}
	part := chainPart{done: managed.done, err: func() error { return managed.err }, stop: func() {
		managed.cancel()
		<-managed.done
		if carrier != nil {
			carrier.stop()
		}
	}}
	return waitChainMode(ctx, part, managed.address)
}

func waitChainMode(ctx context.Context, part chainPart, address string) (chainPart, string, error) {
	for {
		attempt, stop := context.WithTimeout(ctx, serverTimeout)
		_, _, err := probeHTTPSThroughSOCKS(attempt, address, realVerifyURL, nil)
		stop()
		if err == nil {
			return part, address, nil
		}
		select {
		case <-part.done:
			part.stop()
			return chainPart{}, "", errors.New("the first connection of the chain stopped")
		case <-ctx.Done():
			part.stop()
			return chainPart{}, "", errors.New("the first connection of the chain did not answer in time")
		case <-time.After(700 * time.Millisecond):
		}
	}
}

func startSSH(ctx context.Context, privateDir string, server serverlist.Server, upstream string, shield bool) (*sshtunnel.Tunnel, error) {
	address := net.JoinHostPort(server.Address, strconv.Itoa(server.Port))
	dial := dialResolved
	if upstream != "" {
		dial = throughSOCKS(upstream)
	}
	if shield {
		plain := dial
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := plain(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &splitConn{Conn: conn, left: splitWrites}, nil
		}
	}
	return sshtunnel.Start(ctx, sshtunnel.Options{
		Address: address, User: server.User, Password: server.Secret, PrivateKey: server.PrivateKey, Dial: dial,
		CheckHost: func(fingerprint string) error { return checkHostKey(privateDir, address, server.HostKey, fingerprint) },
	})
}

func hostKeysPath(privateDir string) string {
	return filepath.Join(privateDir, "servers", "ssh-hosts.json")
}

func loadHostKeys(privateDir string) (map[string]string, error) {
	keys := map[string]string{}
	raw, err := os.ReadFile(hostKeysPath(privateDir))
	if errors.Is(err, os.ErrNotExist) {
		return keys, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, errors.New("the saved SSH server identities cannot be read")
	}
	return keys, nil
}

func checkHostKey(privateDir, address, pinned, fingerprint string) error {
	changed := errors.New("the identity of this SSH server has changed. Someone may be in between, or the server was reinstalled. If you reinstalled it, choose Forget identity in its menu")
	if pinned != "" {
		if pinned != fingerprint {
			return changed
		}
		return nil
	}
	hostKeysMu.Lock()
	defer hostKeysMu.Unlock()
	keys, err := loadHostKeys(privateDir)
	if err != nil {
		return err
	}
	if known := keys[address]; known != "" {
		if known != fingerprint {
			return changed
		}
		return nil
	}
	keys[address] = fingerprint
	return saveHostKeys(privateDir, keys)
}

func saveHostKeys(privateDir string, keys map[string]string) error {
	raw, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	target := hostKeysPath(privateDir)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	file, err := privateFile(filepath.Dir(target), "ssh-hosts-*.tmp", raw)
	if err != nil {
		return err
	}
	if err := os.Rename(file, target); err != nil {
		_ = os.Remove(file)
		return err
	}
	return nil
}

func ForgetServerIdentity(privateDir, serverID string) error {
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return err
	}
	server, ok := list.Server(serverID)
	if !ok {
		return errors.New("this server no longer exists")
	}
	hostKeysMu.Lock()
	defer hostKeysMu.Unlock()
	keys, err := loadHostKeys(privateDir)
	if err != nil {
		return err
	}
	delete(keys, net.JoinHostPort(server.Address, strconv.Itoa(server.Port)))
	return saveHostKeys(privateDir, keys)
}

func SetServerChain(privateDir, serverID, via string) error {
	return changeServers(privateDir, func(list *serverlist.List) error {
		if serverID != serverlist.MozillaHop {
			if _, ok := list.Server(serverID); !ok {
				return errors.New("this server no longer exists")
			}
		}
		return list.SetVia(serverID, via)
	})
}

func MozillaChain(privateDir string) string {
	serversMu.Lock()
	defer serversMu.Unlock()
	list, err := serverlist.Load(privateDir)
	if err != nil {
		return ""
	}
	return list.Via[serverlist.MozillaHop]
}

func RenameServer(privateDir, serverID, name string) error {
	return changeServers(privateDir, func(list *serverlist.List) error { return list.Rename(serverID, name) })
}

func AddSSHServer(privateDir, name, host string, port int, user, password, privateKey string) (string, error) {
	link, err := serverlist.SSHLink(name, host, port, user, password, privateKey)
	if err != nil {
		return "", err
	}
	return AddServers(privateDir, link, "", "")
}

func AddIKEv2Server(privateDir, name, host, user, password, shared, identity, certificate string) (string, error) {
	link, err := serverlist.IKEv2Link(name, host, user, password, shared, identity, certificate)
	if err != nil {
		return "", err
	}
	return AddServers(privateDir, link, "", "")
}

func Ikev2Profile(privateDir, serverID string) (string, error) {
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return "", err
	}
	server, ok := list.Server(serverID)
	if !ok || server.Protocol != "ikev2" {
		return "", errors.New("this server no longer exists")
	}
	raw, err := json.Marshal(struct {
		Host        string `json:"host"`
		User        string `json:"user"`
		Password    string `json:"password"`
		Shared      string `json:"shared"`
		Identity    string `json:"identity"`
		Certificate string `json:"certificate"`
	}{server.Address, server.User, server.Secret, server.PreShared, server.Identity, server.Certificate})
	return string(raw), err
}

func loadChain(privateDir, id string) (serverlist.Chain, error) {
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return serverlist.Chain{}, err
	}
	return list.Chain(id)
}

func startMozillaChain(ctx context.Context, native nativeOptions) (*fastCarrier, error) {
	chain, err := loadChain(native.privateDir, serverlist.MozillaHop)
	if err != nil || len(chain.Servers) == 0 {
		return nil, err
	}
	setNativeStartupDetail("mozilla", "Connecting to "+chain.Servers[0].Title())
	run, err := startChain(ctx, native, chain)
	if err != nil {
		return nil, fmt.Errorf("the first connection of the chain failed: %w", err)
	}
	return &fastCarrier{address: run.address, chain: run}, nil
}

func TestMozillaLocations(privateDir, codes string) (string, error) {
	wanted := strings.FieldsFunc(codes, func(r rune) bool { return r == ',' })
	if len(wanted) == 0 || len(wanted) > serverBatch {
		return "", fmt.Errorf("test 1 to %d locations at once", serverBatch)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	finish, err := beginServerTest(cancel)
	if err != nil {
		return "", err
	}
	defer finish()
	results, err := measureMozilla(ctx, privateDir, wanted)
	if errors.Is(ctx.Err(), context.Canceled) {
		return "", errors.New("the server test was stopped")
	}
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(results)
	return string(raw), err
}

func measureMozilla(ctx context.Context, privateDir string, codes []string) ([]serverPing, error) {
	state := mozStore(privateDir).Load()
	if !state.SignedIn() {
		return nil, errors.New("sign in to Mozilla first")
	}
	token := state.ProxyPass
	if !state.ProxyPassFresh(time.Now()) {
		var err error
		if _, token, err = refreshMozillaProxyPass(ctx, privateDir); err != nil {
			return nil, err
		}
	}
	countries := mozilla.LoadCachedServerList(mozServerCachePath(privateDir))
	if len(countries) == 0 {
		var err error
		countries, err = mozilla.FetchServerList(ctx, &http.Client{Timeout: 18 * time.Second}, mozilla.DefaultEndpoints(), mozServerCachePath(privateDir))
		if err != nil {
			return nil, err
		}
	}
	results := make([]serverPing, len(codes))
	var wg sync.WaitGroup
	for i, code := range codes {
		wg.Go(func() { results[i] = serverPing{ID: code, MS: measureMozillaLocation(ctx, countries, code, token)} })
	}
	wg.Wait()
	return results, nil
}

func measureMozillaLocation(ctx context.Context, countries []mozilla.Country, code, token string) int64 {
	country := strings.ToUpper(code)
	if country == "AUTO" {
		country = ""
	}
	bounded, cancel := context.WithTimeout(ctx, 2*serverTimeout)
	defer cancel()
	candidate, _, err := mozilla.PickBestCandidate(bounded, countries, country, nil)
	if err != nil {
		return -1
	}
	relay, err := mozilla.StartRelay(bounded, mozilla.RelayOptions{Candidate: candidate, ProxyPass: token, UseUTLS: true})
	if err != nil {
		return -1
	}
	defer func() {
		relay.Cancel()
		<-relay.Done()
	}()
	elapsed, _, err := probeHTTPSThroughSOCKS(bounded, relay.Addr, realVerifyURL, nil)
	if err != nil {
		return -1
	}
	return max(1, elapsed.Milliseconds())
}
