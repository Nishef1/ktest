package mobilebridge

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Nishef1/ktest/internal/egresscheck"
)

// ProbeUploadHealth runs the bounded upload stall probe (2 MiB by default, or
// 12 MiB when full is true) and returns a JSON report for Android diagnostics.
func ProbeUploadHealth(socksAddr string, full bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	res := egresscheck.VerifyRouteUpload(ctx, socksAddr, full)
	payload := map[string]any{
		"status":        string(res.Status),
		"bytes_sent":    res.BytesSent,
		"target_bytes":  res.TargetBytes,
		"duration_ms":   res.Duration.Milliseconds(),
		"bytes_per_sec": res.BytesPerSec,
		"http_status":   res.HTTPStatus,
		"detail":        res.Detail,
		"score":         egresscheck.UploadHealthScore(res),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
