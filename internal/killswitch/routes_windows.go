package killswitch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func CarriesEverything(tunnels []int) bool {
	for _, target := range [][4]byte{{11, 0, 0, 1}, {203, 0, 113, 1}} {
		var index uint32
		if windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: target}, &index) != nil || !slices.Contains(tunnels, int(index)) {
			return false
		}
	}
	return true
}

func virtualAdapter(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc([]string{"windscribe", "tun", "tap", "vpn", "wireguard", "loopback", "vethernet"}, func(part string) bool { return strings.Contains(name, part) })
}

func directGateway() (netip.Addr, int, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return netip.Addr{}, 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var gateway netip.Addr
	var index int
	best := uint32(0)
	for _, row := range table.Rows() {
		hop := row.NextHop.Data[0]
		if row.DestinationPrefix.PrefixLength != 0 || hop == 0 || index != 0 && row.Metric >= best {
			continue
		}
		adapter, err := net.InterfaceByIndex(int(row.InterfaceIndex))
		if err != nil || adapter.Flags&net.FlagUp == 0 || virtualAdapter(adapter.Name) {
			continue
		}
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], hop)
		gateway, index, best = netip.AddrFrom4(raw), adapter.Index, row.Metric
	}
	if index == 0 {
		return netip.Addr{}, 0, errors.New("no physical network with a gateway was found")
	}
	return gateway, index, nil
}

func route(args ...string) error {
	out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "route.exe"), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("route: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func KeepDirect(destination netip.Prefix) (func(), error) {
	gateway, index, err := directGateway()
	if err != nil {
		return nil, err
	}
	mask := net.IP(net.CIDRMask(destination.Bits(), 32)).String()
	target := destination.Masked().Addr().String()
	if err := route("add", target, "mask", mask, gateway.String(), "metric", "1", "if", strconv.Itoa(index)); err != nil && !hasRoute(destination, index) {
		return nil, err
	}
	if !hasRoute(destination, index) {
		return nil, errors.New("Windows did not keep the direct route")
	}
	return func() { _ = route("delete", target, "mask", mask, gateway.String()) }, nil
}

func hasRoute(destination netip.Prefix, index int) bool {
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_INET, &table) != nil {
		return false
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	raw := destination.Masked().Addr().As4()
	return slices.ContainsFunc(table.Rows(), func(row windows.MibIpForwardRow2) bool {
		return int(row.InterfaceIndex) == index && int(row.DestinationPrefix.PrefixLength) == destination.Bits() &&
			row.DestinationPrefix.Prefix.Data[0] == binary.NativeEndian.Uint32(raw[:])
	})
}
