package quickcheck

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMediaJudgementNeedsTheWholeDownload(t *testing.T) {
	for name, c := range map[string]struct {
		item MediaItem
		want string
	}{
		"stalled download": {judge(200, 75<<10, 1024, false, context.DeadlineExceeded), MediaBlocked},
		"no answer":        {judge(0, 0, 1024, false, errors.New("reset")), MediaBlocked},
		"complete":         {judge(200, 200<<10, 1024, false, nil), MediaOpen},
		"sign in page":     {judge(302, 0, 1024, true, nil), MediaOpen},
		"photo redirect":   {judge(302, 0, 1024, false, nil), MediaUnknown},
		"missing sample":   {judge(404, 10, 1024, false, nil), MediaUnknown},
		"empty":            {judge(200, 3, 1024, false, nil), MediaUnknown},
	} {
		if c.item.State != c.want || c.item.Detail == "" {
			t.Errorf("%s: %+v, want %s", name, c.item, c.want)
		}
	}
}

func TestStalledMediaIsReportedAsBlocked(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 75<<10))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, stop := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer stop()
	item := fetchMedia(srv.URL, 1024, false)(ctx, &mediaClient{http: srv.Client()})
	if item.State != MediaBlocked || !strings.Contains(item.Detail, "stopped after 75 KB") {
		t.Fatalf("%+v", item)
	}
}

func TestTelegramSamplesComeFromTheChannelPage(t *testing.T) {
	page := `<i style="background-image:url('https://cdn4.telesco.pe/file/abc.jpg?token=x&amp;y=1')"></i><video src="https://cdn5.telesco.pe/file/v.mp4?token=z"></video><a href="https://evil.example/file/a.jpg">`
	if got := telegramLink(page, false); got != "https://cdn4.telesco.pe/file/abc.jpg?token=x&y=1" {
		t.Fatalf("photo %q", got)
	}
	if got := telegramLink(page, true); got != "https://cdn5.telesco.pe/file/v.mp4?token=z" {
		t.Fatalf("video %q", got)
	}
	if telegramLink("nothing", false) != "" {
		t.Fatal("invented a sample")
	}
}

func TestTelegramHandshakeRequiresItsOwnNonce(t *testing.T) {
	for _, honest := range []bool{true, false} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			request := make([]byte, 42)
			if _, err := io.ReadFull(server, request); err != nil {
				return
			}
			reply := make([]byte, 41)
			binary.LittleEndian.PutUint32(reply[21:], 0x05162463)
			if honest {
				copy(reply[25:], request[26:42])
			}
			_, _ = server.Write(reply)
		}()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if err := requestPQ(client); (err == nil) != honest {
			t.Fatalf("honest=%v err=%v", honest, err)
		}
		client.Close()
	}
}

func TestClosedProxyOpensNoMedia(t *testing.T) {
	began := time.Now()
	for _, platform := range RunMedia(context.Background(), 1, 3*time.Second, nil) {
		for _, item := range platform.Items {
			if item.State == MediaOpen {
				t.Fatalf("%s: %+v", platform.Name, item)
			}
		}
	}
	if time.Since(began) > 8*time.Second {
		t.Fatalf("took %v", time.Since(began))
	}
}
