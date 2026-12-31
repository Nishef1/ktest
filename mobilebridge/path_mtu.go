package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Nishef1/ktest/internal/pathmtu"
)

type pathMTUReport struct {
	Families []pathmtu.Result `json:"families"`
	pathmtu.Advice
}

func MeasurePathMTU() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	report := pathMTUReport{Families: pathmtu.Measure(ctx, pathmtu.Families(), pathmtu.Send)}
	report.Advice = pathmtu.Recommend(report.Families)
	if report.Tunnel == 0 {
		return "", errors.New("No test server answered over UDP on this network, so the packet size could not be measured")
	}
	raw, err := json.Marshal(report)
	return string(raw), err
}
