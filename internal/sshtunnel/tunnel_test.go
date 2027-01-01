package sshtunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/sockswire"
	"github.com/Nishef1/ktest/internal/sshtunnel/sshtest"
	"golang.org/x/crypto/ssh"
)

func options(server *sshtest.Server) Options {
	return Options{Address: server.Addr, User: "user", Password: "secret", Dial: (&net.Dialer{}).DialContext, CheckHost: func(string) error { return nil }}
}

func get(tunnel *Tunnel, url string) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		return sockswire.Dial(ctx, tunnel.Addr, host, port, 4*time.Second)
	}}}
	response, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return string(body), err
}

func TestTrafficPassesAndTheEndIsNoticed(t *testing.T) {
	large := strings.Repeat("0123456789", 200_000)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, large) }))
	defer web.Close()
	server := sshtest.Start(t, "user", "secret", nil)
	tunnel, err := Start(t.Context(), options(server))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if body, err := get(tunnel, web.URL); err != nil || body != large {
		t.Fatal(len(body), err)
	}
	if server.Channels() == 0 {
		t.Fatal("the request did not pass through SSH")
	}
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := "http://" + dead.Addr().String()
	_ = dead.Close()
	if _, err := get(tunnel, closed); err == nil {
		t.Fatal("a closed site answered")
	}
	server.Stop()
	select {
	case <-tunnel.Done():
		if tunnel.Err() == nil {
			t.Fatal("no reason was given")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lost connection was not noticed")
	}
}

func TestSignInFailures(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	server := sshtest.Start(t, "user", "secret", signer.PublicKey())
	wrong := options(server)
	wrong.Password = "other"
	if _, err := Start(t.Context(), wrong); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatal(err)
	}
	stranger := errors.New("stranger")
	strange := options(server)
	strange.CheckHost = func(string) error { return stranger }
	if _, err := Start(t.Context(), strange); !errors.Is(err, stranger) {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("phrase"))
	if err != nil {
		t.Fatal(err)
	}
	keyed := options(server)
	keyed.PrivateKey, keyed.Password = string(pem.EncodeToMemory(block)), "phrase"
	tunnel, err := Start(t.Context(), keyed)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.Close()
	keyed.Password = "bad"
	if _, err := Start(t.Context(), keyed); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Fatal(err)
	}
}
