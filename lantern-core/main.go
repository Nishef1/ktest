package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/getlantern/radiance/backend"
	"github.com/getlantern/radiance/common"
	"github.com/getlantern/radiance/common/env"
	"github.com/getlantern/radiance/common/settings"
	"github.com/getlantern/radiance/servers"
	"github.com/getlantern/radiance/vpn"
)

const countryGrace = 5 * time.Second

type options struct {
	data, deviceID, locale, timezone, logLevel, socks, country string
	wait                                                       time.Duration
	fallback                                                   bool
}

func parseOptions(args []string) (options, error) {
	var o options
	set := flag.NewFlagSet("lantern", flag.ContinueOnError)
	set.StringVar(&o.data, "data", "", "state directory")
	set.StringVar(&o.deviceID, "device-id", "", "stable device identifier")
	set.StringVar(&o.locale, "locale", "en-US", "locale")
	set.StringVar(&o.timezone, "timezone", "", "IANA time zone")
	set.StringVar(&o.logLevel, "log-level", "info", "log level")
	set.StringVar(&o.socks, "socks", "", "SOCKS5 listen address")
	set.StringVar(&o.country, "country", "", "preferred exit country")
	set.DurationVar(&o.wait, "wait", 90*time.Second, "time allowed to connect")
	set.BoolVar(&o.fallback, "fallback-auto", false, "use any country when the preferred one is unavailable")
	if err := set.Parse(args); err != nil {
		return o, err
	}
	o.country = strings.ToUpper(strings.TrimSpace(o.country))
	if o.data == "" || o.socks == "" {
		return o, errors.New("--data and --socks are required")
	}
	return o, nil
}

func pick(list []*servers.Server, country string) string {
	for _, s := range list {
		if s != nil && s.IsLantern && strings.EqualFold(s.Location.CountryCode, country) {
			return s.Tag
		}
	}
	return ""
}

func available(list []*servers.Server) bool {
	for _, s := range list {
		if s != nil && s.IsLantern {
			return true
		}
	}
	return false
}

func choose(ctx context.Context, client *backend.LocalBackend, o options) (string, error) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var firstSeen time.Time
	for {
		list := client.AllServers()
		ready := available(list)
		if ready && firstSeen.IsZero() {
			firstSeen = time.Now()
		}
		switch {
		case o.country == "" && ready:
			return vpn.AutoSelectTag, nil
		case o.country != "":
			if tag := pick(list, o.country); tag != "" {
				return tag, nil
			}
			if ready && time.Since(firstSeen) > countryGrace {
				fmt.Printf("@nd COUNTRY requested=%s failed=no-server\n", o.country)
				if !o.fallback {
					return "", fmt.Errorf("no server in %s", o.country)
				}
				return vpn.AutoSelectTag, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", errors.New("no server list was received in time")
		case <-tick.C:
		}
	}
}

func run(ctx context.Context, o options) error {
	if err := os.Setenv("RADIANCE_SOCKS_ADDRESS", o.socks); err != nil {
		return err
	}
	var client *backend.LocalBackend
	restart := func() error {
		if err := client.DisconnectVPN(); err != nil {
			return err
		}
		return client.ConnectVPN(ctx, vpn.AutoSelectTag)
	}
	var err error
	client, err = backend.NewLocalBackend(ctx, backend.Options{
		DataDir: o.data, LogDir: o.data, Locale: o.locale, TimeZone: o.timezone,
		LogLevel: o.logLevel, DeviceID: o.deviceID, TelemetryConsent: false,
		PlatformInterface: newPlatform(restart),
		EnvOverrides:      map[string]string{env.LogToStdout.String(): "true"},
	})
	if err != nil {
		return err
	}
	defer client.Close()
	if err := settings.Patch(settings.Settings{
		settings.SmartRoutingKey:      false,
		settings.ProxylessKey:         false,
		settings.PeerShareEnabledKey:  false,
		settings.UnboundedKey:         false,
		settings.PreferredLocationKey: &common.PreferredLocation{CountryCode: o.country, Country: o.country},
	}); err != nil {
		return err
	}
	client.Start()
	starting, cancel := context.WithTimeout(ctx, o.wait)
	defer cancel()
	tag, err := choose(starting, client, o)
	if err != nil {
		return err
	}
	if err := client.ConnectVPN(starting, tag); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	fmt.Printf("@nd READY socks=%s servers=%d\n", o.socks, len(client.AllServers()))
	<-ctx.Done()
	return client.DisconnectVPN()
}

func main() {
	o, err := parseOptions(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o); err != nil {
		fmt.Fprintln(os.Stderr, "lantern:", err)
		os.Exit(1)
	}
}
