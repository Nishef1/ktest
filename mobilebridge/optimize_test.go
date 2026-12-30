package mobilebridge

import (
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

func TestOptimizedValuesFollowTheWinningProfile(t *testing.T) {
	plain := optimizedValuesFor(aether.Profile{Args: []string{"--masque", "--h3"}})
	if plain != (optimizedValues{SNI: "auto", Fingerprint: "auto", Fragment: "auto", Opener: "auto"}) {
		t.Fatalf("a core-default winner must leave every field automatic: %+v", plain)
	}
	firefox, ok := tlsshape.FingerprintByName(tlsshape.Firefox)
	if !ok {
		t.Fatal("missing fingerprint")
	}
	args := append([]string{"--masque", "--h2", "--masque-sni", "chess.com", "--fragment", "--fragment-size", "8-16", "--fragment-delay", "2-10", "--opener", "stun"}, firefox.Args()...)
	shaped := optimizedValuesFor(aether.Profile{Args: args, MTU: "1340"})
	want := optimizedValues{SNI: "chess.com", Fingerprint: tlsshape.Firefox, Fragment: "8-16/2-10", Opener: "stun", MTU: "1340"}
	if shaped != want {
		t.Fatalf("values = %+v", shaped)
	}
}
