//go:build !windows

package killswitch

import (
	"errors"
	"net/netip"
)

type Switch struct{}

func Engage([]string) (*Switch, error) {
	return nil, errors.New("the kill switch works on Windows only")
}

func (*Switch) AllowInterface(int) error { return nil }

func (*Switch) Release() {}

func CarriesEverything([]int) bool { return false }

func KeepDirect(netip.Prefix) (func(), error) {
	return nil, errors.New("direct routes work on Windows only")
}

func Tunnels(string) []int { return nil }
