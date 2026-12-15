package egresscheck

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestTransferSampling(t *testing.T) {
	const size = 4096
	for _, tc := range []struct {
		name         string
		status       int
		short        bool
		wantDownload bool
		wantUpload   bool
	}{
		{"complete", http.StatusOK, false, true, true},
		{"authorization required", http.StatusUnauthorized, false, true, false},
		{"short download", http.StatusOK, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("bytes") != strconv.Itoa(size) {
					t.Error("missing transfer size")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Path {
				case "/__down":
					n := size
					if tc.short {
						n--
					}
					_, _ = w.Write(make([]byte, n))
				case "/__up":
					n, err := io.Copy(io.Discard, r.Body)
					if err != nil || n != size || r.ContentLength != size {
						t.Errorf("unexpected upload: %d, %v", n, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(tc.status)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			down, up := sampleTransfer(ctx, srv.Client(), srv.URL, size)
			if (down > 0) != tc.wantDownload || (up > 0) != tc.wantUpload {
				t.Fatalf("unexpected rates: %f, %f", down, up)
			}
		})
	}
}

func TestTransferSamplingRejectsInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if down, up := SampleTransfer(ctx, "", false); down != 0 || up != 0 {
		t.Fatal("invalid route produced evidence")
	}
	if down, up := sampleTransfer(context.Background(), nil, "", 513<<10); down != 0 || up != 0 {
		t.Fatal("oversized request produced evidence")
	}
}

func TestTransferSamplingSkipsUploadAfterProviderRejection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("provider rejection should not trigger upload")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if down, up := sampleTransfer(ctx, srv.Client(), srv.URL, 4096); down != 0 || up != 0 {
		t.Fatal("provider rejection produced transfer evidence")
	}
}

func TestTransferSampleSizeBoundsEntireComparison(t *testing.T) {
	for _, deep := range []bool{false, true} {
		for _, n := range []int{1, 3, 8, 64, 256} {
			size := TransferSampleSize(deep, n)
			if size <= 0 || size > 512<<10 || size*2*n > 2<<20 {
				t.Fatalf("invalid budget for %d candidates: %d", n, size)
			}
			if !deep && size > 128<<10 {
				t.Fatal("quick sample exceeds per-direction cap")
			}
		}
	}
	if TransferSampleSize(true, 0) != 0 || TransferSampleSize(false, -1) != 0 {
		t.Fatal("invalid candidate count")
	}
}
