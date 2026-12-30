//go:build !android

package main

import "github.com/getlantern/radiance/vpn"

func newPlatform(func() error) vpn.PlatformInterface { return nil }
