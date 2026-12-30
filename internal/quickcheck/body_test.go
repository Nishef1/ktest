package quickcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTruncatedProbeBodyIsNotGreen(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	}))
	defer server.Close()
	out := checkTarget(context.Background(), server.Client(), Target{Name: "body", URL: server.URL, Method: http.MethodGet})
	if out.Success || !out.Reachable {
		t.Fatalf("truncated body reported as opened: %+v", out)
	}
}

// A filter that stops a download after the first packets must not be green
// just because the first 4 KiB arrived.
func TestLargerReadCatchesAStalledDownload(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		_, _ = w.Write(make([]byte, 16<<10))
	}))
	defer server.Close()
	target := Target{Name: "stall", URL: server.URL, Method: http.MethodGet}
	if out := checkTarget(context.Background(), server.Client(), target); !out.Success {
		t.Fatalf("the default read stops at 4 KiB: %+v", out)
	}
	target.Read = 64 << 10
	if out := checkTarget(context.Background(), server.Client(), target); out.Success || out.BodyBytes >= 64<<10 {
		t.Fatalf("a stalled download reported as opened: %+v", out)
	}
}
