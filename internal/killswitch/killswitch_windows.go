package killswitch

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

type Switch struct {
	mu       sync.Mutex
	session  *wf.Session
	sublayer wf.SublayerID
	tunnels  map[uint64]bool
}

var outbound = []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6}

func fullPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	short, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return path
	}
	long := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(short, &long[0], uint32(len(long)))
	if err != nil || n == 0 || int(n) > len(long) {
		return path
	}
	return windows.UTF16ToString(long[:n])
}

func ownAccess() error {
	conn, err := net.Dial("udp4", "1.1.1.1:443")
	if err == nil {
		_, err = conn.Write([]byte{0})
		_ = conn.Close()
	}
	if errors.Is(err, windows.WSAEACCES) {
		return errors.New("Windows blocked ktest itself; the block was removed")
	}
	return nil
}

func programs(roots []string) []string {
	var out []string
	for _, root := range roots {
		root = fullPath(root)
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			out = append(out, root)
			continue
		}
		_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && strings.EqualFold(filepath.Ext(path), ".exe") {
				out = append(out, path)
			}
			return nil
		})
	}
	return out
}

func Engage(roots []string) (*Switch, error) {
	allowed := programs(roots)
	if len(allowed) == 0 {
		return nil, errors.New("no program to keep online")
	}
	session, err := wf.New(&wf.Options{Name: "KTest kill switch", Dynamic: true})
	if err != nil {
		return nil, fmt.Errorf("Windows filtering: %w", err)
	}
	s := &Switch{session: session, tunnels: map[uint64]bool{}}
	if err := s.install(allowed); err != nil {
		_ = session.Close()
		return nil, err
	}
	if err := ownAccess(); err != nil {
		_ = session.Close()
		return nil, err
	}
	return s, nil
}

func (s *Switch) install(allowed []string) error {
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	s.sublayer = wf.SublayerID(id)
	if err := s.session.AddSublayer(&wf.Sublayer{ID: s.sublayer, Name: "KTest kill switch", Weight: 0xffff}); err != nil {
		return err
	}
	for _, path := range allowed {
		app, err := wf.AppID(path)
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		if err := s.add(outbound, 10, wf.ActionPermit, &wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: app}); err != nil {
			return err
		}
	}
	if err := s.add(outbound, 10, wf.ActionPermit, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback}); err != nil {
		return err
	}
	for _, text := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "255.255.255.255/32", "224.0.0.0/4", "fe80::/10", "fc00::/7", "ff00::/8"} {
		prefix := netip.MustParsePrefix(text)
		layer := outbound[:1]
		if prefix.Addr().Is6() {
			layer = outbound[1:]
		}
		if err := s.add(layer, 10, wf.ActionPermit, &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: prefix}); err != nil {
			return fmt.Errorf("local network %s: %w", text, err)
		}
	}
	return s.add(outbound, 1, wf.ActionBlock)
}

func (s *Switch) add(layers []wf.LayerID, weight uint64, action wf.Action, conditions ...*wf.Match) error {
	for _, layer := range layers {
		id, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		if err := s.session.AddRule(&wf.Rule{ID: wf.RuleID(id), Name: "KTest kill switch", Layer: layer, Sublayer: s.sublayer, Weight: weight, Conditions: conditions, Action: action}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Switch) AllowInterface(index int) error {
	row := windows.MibIfRow2{InterfaceIndex: uint32(index)}
	if err := windows.GetIfEntry2Ex(0, &row); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session == nil || s.tunnels[row.InterfaceLuid] {
		return nil
	}
	if err := s.add(outbound, 10, wf.ActionPermit, &wf.Match{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: row.InterfaceLuid}); err != nil {
		return err
	}
	s.tunnels[row.InterfaceLuid] = true
	return nil
}

func (s *Switch) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil {
		_ = s.session.Close()
		s.session = nil
	}
}

func Tunnels(prefix string) []int {
	interfaces, _ := net.Interfaces()
	var out []int
	for _, item := range interfaces {
		if item.Flags&net.FlagUp == 0 || !strings.HasPrefix(strings.ToLower(item.Name), strings.ToLower(prefix)) {
			continue
		}
		if addresses, err := item.Addrs(); err == nil && len(addresses) > 0 {
			out = append(out, item.Index)
		}
	}
	return out
}
