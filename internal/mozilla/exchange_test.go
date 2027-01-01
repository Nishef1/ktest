package mozilla

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCodeExchangeSendsNoScope(t *testing.T) {
	fields := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &fields)
		if _, sent := fields["scope"]; sent {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errno":109,"message":"Invalid request parameter"}`)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"a","refresh_token":"r","expires_in":60}`)
	}))
	defer server.Close()
	ep := Endpoints{OAuthTokenURL: server.URL}
	state, err := ExchangeCode(t.Context(), server.Client(), ep, "code", "verifier")
	if err != nil || state.AccessToken != "a" {
		t.Fatal(state, err)
	}
	if fields["code"] != "code" || fields["code_verifier"] != "verifier" || fields["grant_type"] != "authorization_code" {
		t.Fatalf("%v", fields)
	}
	if _, err := Refresh(t.Context(), server.Client(), ep, "r"); err == nil || !strings.Contains(err.Error(), "Invalid request parameter") {
		t.Fatal(err)
	}
}
