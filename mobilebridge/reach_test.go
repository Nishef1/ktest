package mobilebridge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNetworkReachTellsACutInternationalLinkFromNoInternet(t *testing.T) {
	dialing := func(up []string) func(context.Context, string) error {
		return func(_ context.Context, address string) error {
			if slices.Contains(up, address) {
				return nil
			}
			return errors.New("unreachable")
		}
	}
	resolving := func(answer string) func(context.Context, string) ([]string, error) {
		return func(_ context.Context, host string) ([]string, error) {
			if !strings.HasSuffix(host, reachZone) {
				return nil, errors.New("unexpected name " + host)
			}
			return []string{answer}, nil
		}
	}
	for _, c := range []struct {
		up     []string
		answer string
		want   string
	}{
		{[]string{reachForeign[2]}, reachAnswer, "open"},
		{[]string{reachDomestic[1]}, "10.10.34.35", "national"},
		{[]string{reachDomestic[0]}, reachAnswer, "national-dns"},
		{nil, reachAnswer, "offline"},
	} {
		if got := networkReach(context.Background(), dialing(c.up), dialing(c.up), resolving(c.answer)); got != c.want {
			t.Errorf("reachable %v, DNS %s: got %q, want %q", c.up, c.answer, got, c.want)
		}
	}
}
