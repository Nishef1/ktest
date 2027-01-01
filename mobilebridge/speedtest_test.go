package mobilebridge

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func speedNow(t *testing.T) speedReport {
	t.Helper()
	var report speedReport
	if err := json.Unmarshal([]byte(SpeedTestStatus()), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func waitSpeed(t *testing.T) speedReport {
	t.Helper()
	for range 400 {
		if report := speedNow(t); !report.Running {
			return report
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the speed test did not end")
	return speedReport{}
}

func TestSpeedTestMeasuresBothWaysAndRespectsTheLimit(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		if r.URL.Query().Get("bytes") != "0" {
			_, _ = io.CopyN(w, zeros{}, speedChunk)
		}
	}))
	defer site.Close()
	old := speedSite
	speedSite = site.URL
	defer func() { speedSite = old }()
	if err := startSpeedTest(site.Client(), 40_000_000, false); err != nil {
		t.Fatal(err)
	}
	if err := startSpeedTest(site.Client(), 0, false); err == nil {
		t.Fatal("two tests ran at once")
	}
	report := waitSpeed(t)
	if report.Phase != "done" || report.Ping < 1 || report.Download <= 0 || report.Upload <= 0 || report.Used < 40_000_000 {
		t.Fatalf("%+v", report)
	}
	if err := startSpeedTest(site.Client(), 0, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	StopSpeedTest()
	if report := waitSpeed(t); report.Phase != "stopped" {
		t.Fatalf("%+v", report)
	}
	speedSite = "http://127.0.0.1:1"
	if err := startSpeedTest(site.Client(), 0, false); err != nil {
		t.Fatal(err)
	}
	if report := waitSpeed(t); report.Phase != "failed" || report.Error == "" {
		t.Fatalf("%+v", report)
	}
}
