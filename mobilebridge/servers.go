package mobilebridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/corelog"
	"github.com/Nishef1/ktest/internal/coreprocess"
	"github.com/Nishef1/ktest/internal/coresettings"
	"github.com/Nishef1/ktest/internal/serverlist"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/sockswire"
	"github.com/Nishef1/ktest/internal/xraycfg"
)

const (
	serverBatch     = 16
	serverTimeout   = 8 * time.Second
	otherFamilyWait = 300 * time.Millisecond
	pingHedgeDelay  = 2500 * time.Millisecond
)

var (
	serversMu      sync.Mutex
	serverPingsMu  sync.Mutex
	serverPings    = map[string]int64{}
	serverTestMu   sync.Mutex
	serverTestStop context.CancelFunc

	serverCoreBinary = func(nativeDir string) (string, error) { return xraycfg.AndroidBinary(nativeDir, runtime.GOARCH) }
)

type serverView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Country  string `json:"country,omitempty"`
	Detail   string `json:"detail"`
	Address  string `json:"address"`
	Via      string `json:"via,omitempty"`
	Protocol string `json:"protocol"`
}

type groupView struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	URL     string       `json:"url,omitempty"`
	Updated int64        `json:"updated,omitempty"`
	Skipped int          `json:"skipped,omitempty"`
	Servers []serverView `json:"servers"`
}

type serverChange struct {
	Group   string `json:"group"`
	Name    string `json:"name"`
	Added   int    `json:"added"`
	Total   int    `json:"total"`
	Skipped int    `json:"skipped"`
}

type serverPing struct {
	ID    string `json:"id"`
	MS    int64  `json:"ms"`
	Error string `json:"error,omitempty"`
}

func CustomServersSupported(nativeDir string) bool {
	_, err := serverCoreBinary(nativeDir)
	return err == nil
}

func ServerGroups(privateDir string) (string, error) {
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return "", err
	}
	views := make([]groupView, 0, len(list.Groups))
	for _, group := range list.Groups {
		view := groupView{ID: group.ID, Name: group.Name, URL: group.URL, Updated: group.Updated, Skipped: group.Skipped, Servers: []serverView{}}
		for _, server := range group.Servers() {
			view.Servers = append(view.Servers, serverView{ID: server.ID, Name: list.Title(server), Country: server.Country(), Detail: server.Detail(), Address: server.Address,
				Via: list.Via[server.ID], Protocol: server.Protocol})
		}
		views = append(views, view)
	}
	raw, err := json.Marshal(views)
	return string(raw), err
}

func changeServers(privateDir string, change func(*serverlist.List) error) error {
	if !realPrivateDirectory(privateDir) {
		return errors.New("servers need an app-private directory")
	}
	serversMu.Lock()
	defer serversMu.Unlock()
	list, err := serverlist.Load(privateDir)
	if err != nil {
		return err
	}
	if err := change(&list); err != nil {
		return err
	}
	return list.Save(privateDir)
}

func AddServers(privateDir, text, name, groupID string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", errors.New("paste a subscription link or one or more server links first")
	}
	lower := strings.ToLower(text)
	if (strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")) && !strings.ContainsAny(text, "\r\n\t ") {
		return addSubscription(privateDir, text, name)
	}
	servers, skipped, err := serverlist.ReadText(text)
	if err != nil {
		return "", err
	}
	change := serverChange{Skipped: skipped}
	err = changeServers(privateDir, func(list *serverlist.List) error {
		if groupID == "" {
			groupID = serverlist.ManualGroup
		}
		group := list.Find(groupID)
		if group == nil {
			if groupID != serverlist.ManualGroup {
				return errors.New("this group no longer exists")
			}
			list.Groups = append(list.Groups, serverlist.Group{ID: serverlist.ManualGroup, Name: "My servers", Links: []string{}})
			group = list.Find(groupID)
		}
		if group.URL != "" {
			return errors.New("an update would remove servers added to a subscription; choose another group")
		}
		change.Added = group.Add(servers)
		change.Group, change.Name, change.Total = group.ID, group.Name, len(group.Links)
		return nil
	})
	return encodeChange(change, err)
}

func encodeChange(change serverChange, err error) (string, error) {
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(change)
	return string(raw), err
}

func addSubscription(privateDir, rawURL, name string) (string, error) {
	rawURL, err := serverlist.CheckURL(rawURL)
	if err != nil {
		return "", err
	}
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return "", err
	}
	for _, group := range list.Groups {
		if group.URL == rawURL {
			return UpdateSubscription(privateDir, group.ID)
		}
	}
	fetched, err := fetchSubscription(rawURL)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(name) == "" {
		name = fetched.Name
	}
	group, err := serverlist.NewGroup(name, rawURL)
	if err != nil {
		return "", err
	}
	group.Replace(fetched.Servers, fetched.Skipped, time.Now())
	err = changeServers(privateDir, func(list *serverlist.List) error {
		list.Groups = append(list.Groups, group)
		return nil
	})
	return encodeChange(serverChange{Group: group.ID, Name: group.Name, Added: len(group.Links), Total: len(group.Links), Skipped: group.Skipped}, err)
}

func UpdateSubscription(privateDir, groupID string) (string, error) {
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return "", err
	}
	group := list.Find(groupID)
	if group == nil || group.URL == "" {
		return "", errors.New("this subscription no longer exists")
	}
	fetched, err := fetchSubscription(group.URL)
	if err != nil {
		return "", err
	}
	var change serverChange
	err = changeServers(privateDir, func(list *serverlist.List) error {
		group := list.Find(groupID)
		if group == nil {
			return errors.New("this subscription no longer exists")
		}
		old := *group
		group.Replace(fetched.Servers, fetched.Skipped, time.Now())
		change = serverChange{Group: group.ID, Name: group.Name, Added: old.Add(fetched.Servers), Total: len(group.Links), Skipped: group.Skipped}
		return nil
	})
	return encodeChange(change, err)
}

func AddServerGroup(privateDir, name string) (string, error) {
	group, err := serverlist.NewGroup(name, "")
	if err != nil {
		return "", err
	}
	return group.ID, changeServers(privateDir, func(list *serverlist.List) error {
		list.Groups = append(list.Groups, group)
		return nil
	})
}

func RenameServerGroup(privateDir, groupID, name string) error {
	named, err := serverlist.NewGroup(name, "")
	if err != nil {
		return err
	}
	return changeServers(privateDir, func(list *serverlist.List) error {
		group := list.Find(groupID)
		if group == nil {
			return errors.New("this group no longer exists")
		}
		group.Name = named.Name
		return nil
	})
}

func DeleteServerGroup(privateDir, groupID string) error {
	return changeServers(privateDir, func(list *serverlist.List) error {
		if !list.Remove(groupID) {
			return errors.New("this group no longer exists")
		}
		return nil
	})
}

func DeleteServer(privateDir, groupID, serverID string) error {
	return changeServers(privateDir, func(list *serverlist.List) error {
		if !list.RemoveServer(groupID, serverID) {
			return errors.New("this server no longer exists")
		}
		return nil
	})
}

func ServerLink(privateDir, serverID string) (string, error) {
	serversMu.Lock()
	defer serversMu.Unlock()
	list, err := serverlist.Load(privateDir)
	if err != nil {
		return "", err
	}
	server, ok := list.Server(serverID)
	if !ok {
		return "", errors.New("this server no longer exists")
	}
	return server.Link, nil
}

func fetchSubscription(rawURL string) (serverlist.Fetched, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	proxyMu.Lock()
	through := ""
	if activeProxy != nil && activeProxy.socks != nil {
		through = activeProxy.socks.Addr().String()
	}
	proxyMu.Unlock()
	if through != "" {
		attempt, stop := context.WithTimeout(ctx, 20*time.Second)
		fetched, err := serverlist.Fetch(attempt, rawURL, func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return sockswire.Dial(ctx, through, host, port, 12*time.Second)
		}, connectiondns.Roots())
		stop()
		if err == nil {
			return fetched, nil
		}
	}
	return serverlist.Fetch(ctx, rawURL, dialResolved, connectiondns.Roots())
}

func serverAddresses(ctx context.Context, host string) []netip.Addr {
	if net.ParseIP(host) != nil {
		return nil
	}
	hosts, err := coresettings.ParseHosts(currentCoreSettings().Hosts)
	if err == nil {
		if mapped := hosts.Find(host); len(mapped) > 0 {
			return mapped
		}
	}
	four, six, err := connectiondns.MobileResolversPolicy("balanced", "", currentDNSOverride(), false)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	found := make([][]string, 2)
	var wg sync.WaitGroup
	wg.Go(func() {
		found[0], _ = four(ctx, host)
		if len(found[0]) > 0 {
			time.AfterFunc(otherFamilyWait, cancel)
		}
	})
	wg.Go(func() {
		short, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		found[1], _ = six(short, host)
	})
	wg.Wait()
	var out []netip.Addr
	for _, family := range found {
		for _, text := range family {
			if address, err := netip.ParseAddr(text); err == nil {
				out = append(out, address)
			}
		}
	}
	return out
}

func dialResolved(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if found := serverAddresses(ctx, host); len(found) > 0 {
		return raceDial(ctx, dialer.DialContext, network, found, port)
	}
	return dialer.DialContext(ctx, network, address)
}

func serverOptions(ctx context.Context, privateDir string, entries []serverlist.Entry, shield bool) (serverlist.Options, map[string]error) {
	settings := currentCoreSettings()
	o := serverlist.Options{
		LogLevel: settings.LogLevel, Sniffing: settings.Sniffing, RouteOnly: settings.RouteOnly,
		DNS: serverDNS(settings.DirectServer()), ReplaceAddress: settings.DomainResolution == coresettings.ResolveReplace,
		Mux: settings.Mux, MuxConcurrency: settings.MuxConcurrency, Fragment: settings.Fragment,
		FragmentPackets: settings.FragmentPackets, FragmentLength: settings.FragmentLength, FragmentInterval: settings.FragmentInterval,
		Addresses: map[string][]netip.Addr{}, Reached: map[string]netip.AddrPort{}, AntiDPI: shield, SystemCA: currentDeviceCAs() != "",
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	seen := map[string]bool{}
	var servers []serverlist.Server
	for _, entry := range entries {
		servers = append(servers, entry.Servers...)
	}
	for _, server := range servers {
		if settings.DomainResolution == coresettings.ResolveNone && server.Protocol != "wireguard" || seen[server.Address] {
			continue
		}
		seen[server.Address] = true
		wg.Go(func() {
			if addresses := serverAddresses(ctx, server.Address); len(addresses) > 0 {
				mu.Lock()
				o.Addresses[server.Address] = addresses
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if settings.DomainResolution == coresettings.ResolveNone {
		return o, nil
	}
	saved := loadSavedAddresses(privateDir)
	knownEdges.offer(loadVerifiedCDNEdges(privateDir, "cloudflare"))
	reasons := map[string]error{}
	for _, entry := range entries {
		server := entry.Servers[len(entry.Servers)-1]
		if entry.Upstream != "" && !entry.Carrier || server.Shield() == serverlist.ShieldNoise || server.Protocol == "ssh" || server.Protocol == "ikev2" {
			continue
		}
		wg.Go(func() {
			mu.Lock()
			own := slices.Clone(o.Addresses[server.Address])
			mu.Unlock()
			if literal, err := netip.ParseAddr(server.Address); err == nil {
				own = []netip.Addr{literal}
			}
			var behind []netip.Addr
			if name := server.ServerName(); server.CDNTransport() && name != server.Address && !slices.ContainsFunc(own, smartproxy.CloudflareAddress) {
				behind = serverAddresses(ctx, name)
			}
			plan := planAddresses(server, own, behind)
			dial := (&net.Dialer{}).DialContext
			if entry.Carrier {
				if !plan.cdn {
					return
				}
				dial = throughSOCKS(entry.Upstream)
			}
			if last, ok := saved[server.ID]; ok && plan.cdn {
				plan.own = append([]netip.AddrPort{last}, plan.own...)
			}
			address, err := findAddress(ctx, dial, server, plan)
			mu.Lock()
			defer mu.Unlock()
			if address.IsValid() {
				o.Reached[server.ID] = address
			} else if err != nil {
				reasons[server.ID] = err
			}
		})
	}
	wg.Wait()
	_ = saveAddresses(privateDir, o.Reached)
	return o, reasons
}

func serverDNS(direct string) []string {
	fallback := []string{"https+local://1.1.1.1/dns-query", "https+local://8.8.8.8/dns-query"}
	if direct == "" {
		return fallback
	}
	if u, err := url.Parse(direct); err == nil && u.Scheme == "https" {
		u.Scheme = "https+local"
		return append([]string{u.String()}, fallback...)
	}
	return append([]string{"tcp+local://" + direct}, fallback...)
}

func dialedAddresses(entries []serverlist.Entry, options serverlist.Options) []netip.Addr {
	var out []netip.Addr
	for _, entry := range entries {
		if entry.Upstream != "" || len(entry.Servers) == 0 {
			continue
		}
		server := entry.Servers[len(entry.Servers)-1]
		out = append(out, options.Addresses[server.Address]...)
		if reached, ok := options.Reached[server.ID]; ok {
			out = append(out, reached.Addr())
		}
		if literal, err := netip.ParseAddr(server.Address); err == nil {
			out = append(out, literal)
		}
	}
	return out
}

type serverCore struct {
	remote  []netip.Addr
	ports   []int
	reasons map[string]error
	done    chan struct{}
	stop    context.CancelFunc
	err     error
}

func localPorts(count int) ([]int, error) {
	ports := make([]int, count)
	for i := range ports {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer listener.Close()
		ports[i] = listener.Addr().(*net.TCPAddr).Port
	}
	return ports, nil
}

func startServerCore(ctx context.Context, nativeDir, privateDir string, entries []serverlist.Entry, shield bool) (*serverCore, error) {
	return runServerCore(ctx, nativeDir, privateDir, entries, shield, loadTechniques(privateDir))
}

func runServerCore(ctx context.Context, nativeDir, privateDir string, entries []serverlist.Entry, shield bool, techniques map[string]serverlist.Technique) (*serverCore, error) {
	if !realPrivateDirectory(privateDir) {
		return nil, errors.New("custom servers need an app-private directory")
	}
	binary, err := serverCoreBinary(nativeDir)
	if err != nil {
		return nil, err
	}
	ports, err := localPorts(len(entries))
	if err != nil {
		return nil, err
	}
	options, reasons := serverOptions(ctx, privateDir, entries, shield)
	options.Techniques = techniques
	relayed, relays, err := relayWireGuard(entries, options.Addresses, techniques, func(serverID string) {
		_ = saveTechnique(privateDir, serverID, serverlist.TechniqueRotate)
	})
	if err != nil {
		return nil, err
	}
	handedOver := false
	defer func() {
		if !handedOver {
			relays.close()
		}
	}()
	payload, err := serverlist.ChainConfig(relayed, ports, options)
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Join(privateDir, "xray")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	config, err := privateFile(stateDir, "server-*.json", payload)
	if err != nil {
		return nil, err
	}
	environment := os.Environ()
	certificates := ""
	if extra := currentDeviceCAs(); extra != "" {
		if certificates, err = privateFile(stateDir, "ca-*.pem", []byte(extra)); err != nil {
			_ = os.Remove(config)
			return nil, err
		}
		environment = append(environment, "SSL_CERT_FILE="+certificates)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	core := &serverCore{remote: dialedAddresses(entries, options), ports: ports, reasons: reasons, done: make(chan struct{}), stop: cancel}
	tail := newTailBuffer(1024)
	command := coreprocess.Command(runCtx, binary, "run", "-c", config)
	command.Env = environment
	command.Stdout = io.MultiWriter(tail, &corelog.Writer{})
	command.Stderr = command.Stdout
	handedOver = true
	go func() {
		defer close(core.done)
		defer relays.close()
		defer func() {
			_ = os.Remove(config)
			if certificates != "" {
				_ = os.Remove(certificates)
			}
		}()
		err := coreprocess.Run(command)
		if runCtx.Err() != nil {
			return
		}
		core.err = errors.New("the server core stopped")
		if text := lastReason(tail.String()); text != "" {
			core.err = errors.New(text)
		} else if err != nil {
			core.err = fmt.Errorf("the server core stopped: %w", err)
		}
	}()
	ready, finish := context.WithTimeout(ctx, 6*time.Second)
	defer finish()
	for {
		conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ready, "tcp4", core.address(len(ports)-1))
		if err == nil {
			_ = conn.Close()
			return core, nil
		}
		select {
		case <-core.done:
			return nil, core.err
		case <-ready.Done():
			core.close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("the server core did not start in time")
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func lastReason(log string) string {
	lines := strings.Split(strings.TrimSpace(log), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if !strings.HasPrefix(last, "Failed to start") {
		return ""
	}
	parts := strings.Split(last, " > ")
	return "the server core refused this server: " + parts[len(parts)-1]
}

func privateFile(dir, pattern string, data []byte) (string, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(file.Chmod(0600), writeErr, file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

func (c *serverCore) address(i int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(c.ports[i]))
}

func (c *serverCore) close() {
	c.stop()
	<-c.done
}

func measurePlain(ctx context.Context, nativeDir, privateDir string, servers []serverlist.Server, shield bool, carrier string) []serverPing {
	results := make([]serverPing, len(servers))
	entries := make([]serverlist.Entry, len(servers))
	for i, server := range servers {
		entries[i] = serverlist.Entry{Servers: []serverlist.Server{server}}
		if server.Shield() == serverlist.ShieldHello {
			entries[i].Upstream, entries[i].Carrier = carrier, carrier != ""
		}
	}
	core, err := startServerCore(ctx, nativeDir, privateDir, entries, shield)
	if err != nil {
		if len(servers) > 1 && ctx.Err() == nil {
			middle := len(servers) / 2
			return append(measurePlain(ctx, nativeDir, privateDir, servers[:middle], shield, carrier), measurePlain(ctx, nativeDir, privateDir, servers[middle:], shield, carrier)...)
		}
		for i, server := range servers {
			results[i] = serverPing{ID: server.ID, MS: -1, Error: err.Error()}
		}
		return results
	}
	defer core.close()
	var wg sync.WaitGroup
	for i, server := range servers {
		wg.Go(func() {
			results[i] = measureThrough(ctx, server.ID, core.address(i))
			if reason := core.reasons[server.ID]; reason != nil && results[i].MS < 0 {
				results[i].Error = reason.Error()
			}
		})
	}
	wg.Wait()
	return results
}

func measureThrough(ctx context.Context, id, address string) serverPing {
	ctx, cancel := context.WithTimeout(ctx, serverTimeout+pingHedgeDelay)
	defer cancel()
	type attempt struct {
		took time.Duration
		err  error
	}
	results := make(chan attempt, 2)
	start := func() {
		go func() {
			took, _, err := probeHTTPSThroughSOCKS(ctx, address, realVerifyURL, nil)
			results <- attempt{took, err}
		}()
	}
	start()
	started, ended := 1, 0
	hedge := time.NewTimer(pingHedgeDelay)
	defer hedge.Stop()
	result := serverPing{ID: id, MS: -1, Error: "Timeout"}
	for ended < started {
		select {
		case <-hedge.C:
			if started == 1 {
				start()
				started++
			}
		case done := <-results:
			ended++
			if done.err == nil {
				return serverPing{ID: id, MS: max(1, done.took.Milliseconds())}
			}
			var slow net.Error
			if !errors.Is(done.err, context.DeadlineExceeded) && !(errors.As(done.err, &slow) && slow.Timeout()) {
				result.Error = "The server closed the connection"
			}
			if started == 1 && ctx.Err() == nil {
				start()
				started++
			}
		}
	}
	return result
}

func measureServers(ctx context.Context, nativeDir, privateDir string, list serverlist.List, servers []serverlist.Server) []serverPing {
	results := make([]serverPing, len(servers))
	var plain []serverlist.Server
	var places []int
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, server := range servers {
		chain, err := list.Chain(server.ID)
		switch {
		case err != nil:
			results[i] = serverPing{ID: server.ID, MS: -1, Error: err.Error()}
		case server.Protocol == "ikev2" || chain.Mode != "" && chain.Mode != "fast":
			results[i] = serverPing{ID: server.ID, Error: "Measured when you connect"}
		case len(chain.Servers) == 1 && chain.Mode == "" && server.Protocol != "wireguard" && server.Protocol != "ssh":
			plain, places = append(plain, server), append(places, i)
		default:
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				run, err := startChain(ctx, nativeOptions{libraryDir: nativeDir, privateDir: privateDir}, chain)
				if err != nil {
					results[i] = serverPing{ID: server.ID, MS: -1, Error: err.Error()}
					return
				}
				defer run.close()
				results[i] = measureThrough(ctx, server.ID, run.address)
			})
		}
	}
	if len(plain) > 0 {
		shield, carrier := currentCoreSettings().AntiDPI, ""
		if shield && slices.ContainsFunc(plain, func(s serverlist.Server) bool { return s.Shield() == serverlist.ShieldHello }) {
			if run, err := startServerCarrier(ctx, nativeDir, privateDir); err == nil {
				defer run.stop()
				carrier = run.address
			}
		}
		for k, result := range measurePlain(ctx, nativeDir, privateDir, plain, shield, carrier) {
			results[places[k]] = result
		}
	}
	wg.Wait()
	serverPingsMu.Lock()
	for _, result := range results {
		if result.MS != 0 {
			serverPings[result.ID] = result.MS
		}
	}
	serverPingsMu.Unlock()
	return results
}

func beginServerTest(cancel context.CancelFunc) (func(), error) {
	serverTestMu.Lock()
	defer serverTestMu.Unlock()
	if serverTestStop != nil {
		return nil, errors.New("a server test is already running")
	}
	serverTestStop = cancel
	return func() {
		serverTestMu.Lock()
		serverTestStop = nil
		serverTestMu.Unlock()
	}, nil
}

func TestServers(nativeDir, privateDir, serverIDs string) (string, error) {
	ids := strings.FieldsFunc(serverIDs, func(r rune) bool { return r == ',' })
	if len(ids) == 0 || len(ids) > serverBatch {
		return "", fmt.Errorf("test 1 to %d servers at once", serverBatch)
	}
	serversMu.Lock()
	list, err := serverlist.Load(privateDir)
	serversMu.Unlock()
	if err != nil {
		return "", err
	}
	var servers []serverlist.Server
	for _, id := range ids {
		if server, ok := list.Server(id); ok {
			servers = append(servers, server)
		}
	}
	if len(servers) == 0 {
		return "", errors.New("these servers no longer exist")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	finish, err := beginServerTest(cancel)
	if err != nil {
		return "", err
	}
	defer finish()
	results := measureServers(ctx, nativeDir, privateDir, list, servers)
	if errors.Is(ctx.Err(), context.Canceled) {
		return "", errors.New("the server test was stopped")
	}
	raw, err := json.Marshal(results)
	return string(raw), err
}

func CancelServerTests() {
	serverTestMu.Lock()
	defer serverTestMu.Unlock()
	if serverTestStop != nil {
		serverTestStop()
	}
}

func pickServer(ctx context.Context, nativeDir, privateDir string, list serverlist.List, groupID string) (serverlist.Server, error) {
	var candidates []serverlist.Server
	seen := map[string]bool{}
	for _, group := range list.Groups {
		if groupID != "" && group.ID != groupID {
			continue
		}
		for _, server := range group.Servers() {
			if !seen[server.ID] && server.Protocol != "ikev2" {
				seen[server.ID] = true
				candidates = append(candidates, server)
			}
		}
	}
	if len(candidates) == 0 {
		return serverlist.Server{}, errors.New("add a subscription or a server first")
	}
	serverPingsMu.Lock()
	rank := make(map[string]int64, len(candidates))
	for _, server := range candidates {
		ping, known := serverPings[server.ID]
		switch {
		case !known:
			rank[server.ID] = 1 << 30
		case ping < 0:
			rank[server.ID] = 1 << 31
		default:
			rank[server.ID] = ping
		}
	}
	serverPingsMu.Unlock()
	sort.SliceStable(candidates, func(a, b int) bool { return rank[candidates[a].ID] < rank[candidates[b].ID] })
	for start := 0; start < len(candidates) && ctx.Err() == nil; start += serverBatch {
		batch := candidates[start:min(start+serverBatch, len(candidates))]
		best := -1
		results := measureServers(ctx, nativeDir, privateDir, list, batch)
		for i, result := range results {
			if result.MS > 0 && (best < 0 || result.MS < results[best].MS) {
				best = i
			}
		}
		if best >= 0 {
			return batch[best], nil
		}
	}
	return serverlist.Server{}, errors.New("none of the tested servers answered")
}

func launchServerManaged(ctx context.Context, opts nativeOptions) (*nativeCore, error) {
	serversMu.Lock()
	list, err := serverlist.Load(opts.privateDir)
	serversMu.Unlock()
	if err != nil {
		return nil, err
	}
	server, ok := list.Server(opts.method)
	if groupID, automatic := strings.CutPrefix(opts.method, "auto"); automatic || opts.method == "" {
		setNativeStartupDetail("server", "Looking for the fastest server")
		picking, cancel := context.WithTimeout(ctx, 50*time.Second)
		server, err = pickServer(picking, opts.libraryDir, opts.privateDir, list, strings.TrimPrefix(groupID, ":"))
		cancel()
		if err != nil {
			return nil, err
		}
	} else if !ok {
		return nil, errors.New("the selected server no longer exists; choose another one")
	}
	chain, err := list.Chain(server.ID)
	if err != nil {
		return nil, err
	}
	if server.Protocol == "ikev2" {
		return nil, errors.New("IKEv2 servers connect through the VPN of the system itself, for the whole device")
	}
	setNativeStartupDetail("server", "Connecting to "+list.Title(server))
	run, err := startChain(ctx, opts, chain)
	if err != nil {
		return nil, err
	}
	managed := &nativeCore{remote: run.remote, address: run.address, method: server.ID, tlsSummary: server.Detail(), cancel: run.stop, done: make(chan struct{})}
	go func() {
		<-run.done
		managed.err = run.err
		close(managed.done)
	}()
	return managed, nil
}

func ConnectionPing() int64 {
	proxyMu.Lock()
	address := ""
	if activeProxy != nil && activeProxy.socks != nil {
		address = activeProxy.socks.Addr().String()
	}
	proxyMu.Unlock()
	if address == "" {
		return -1
	}
	return pingThrough(address, realVerifyURL, nil)
}

func pingThrough(address, target string, secure *tls.Config) int64 {
	best := int64(-1)
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), serverTimeout)
		elapsed, _, err := probeHTTPSThroughSOCKS(ctx, address, target, secure)
		cancel()
		if err != nil {
			continue
		}
		if ms := max(1, elapsed.Milliseconds()); best < 0 || ms < best {
			best = ms
		}
	}
	return best
}
