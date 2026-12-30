package mobilebridge

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestHungVerificationReturnsAndFreesTheNextTest(t *testing.T) {
	dir := t.TempDir()
	release := make(chan struct{})
	hang := func(context.Context, verifyLimits, string, string, string, bool, string, string) (routeVerification, error) {
		<-release
		return routeVerification{}, nil
	}
	began := time.Now()
	raw, err := runRouteVerification(verifyLimits{100 * time.Millisecond, 50 * time.Millisecond}, 100*time.Millisecond, hang, "aether", "auto", "", false, dir, dir)
	if err != nil || time.Since(began) > 2*time.Second {
		t.Fatalf("err=%v took=%v", err, time.Since(began))
	}
	var result routeVerification
	if err := json.Unmarshal([]byte(raw), &result); err != nil || result.OK || !result.TimedOut {
		t.Fatalf("%s %v", raw, err)
	}
	if AwaitRouteVerification(20) {
		t.Fatal("reported idle while the core was still closing")
	}
	close(release)
	if !AwaitRouteVerification(2000) {
		t.Fatal("cleanup did not finish")
	}
	quick := func(context.Context, verifyLimits, string, string, string, bool, string, string) (routeVerification, error) {
		return routeVerification{OK: true}, nil
	}
	if _, err := runRouteVerification(verifyLimits{time.Second, time.Second}, time.Second, quick, "aether", "auto", "", false, dir, dir); err != nil {
		t.Fatalf("next test was refused: %v", err)
	}
}

func TestCancelStopsOnlyTheCurrentVerification(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	wait := func(ctx context.Context, _ verifyLimits, _, _, _ string, _ bool, _, _ string) (routeVerification, error) {
		close(started)
		<-ctx.Done()
		return routeVerification{}, ctx.Err()
	}
	go func() { <-started; CancelRouteVerification() }()
	if _, err := runRouteVerification(verifyLimits{time.Minute, time.Second}, time.Second, wait, "tor", "auto", "", false, dir, dir); err == nil || err.Error() != "test canceled" {
		t.Fatalf("err=%v", err)
	}
	if !AwaitRouteVerification(2000) {
		t.Fatal("still busy after cancel")
	}
}

func TestQuickBudgetsAreShorterAndEnrollmentTimeIsGrantedOnce(t *testing.T) {
	for _, mode := range []string{"aether", "psiphon", "tor", "lantern", "mozilla", "fast"} {
		if quickVerifyBudget(mode, "gool-h2") >= routeVerifyBudget(mode) {
			t.Errorf("%s is not quicker in a batch", mode)
		}
	}
	routeVerifyMu.Lock()
	quickEnrollmentTried = map[string]time.Time{}
	routeVerifyMu.Unlock()
	now := time.Now()
	if enrollmentExtra("aether", "masque-h2", t.TempDir(), now) == 0 {
		t.Fatal("no time to register the first identity")
	}
	if enrollmentExtra("aether", "masque-h3", t.TempDir(), now) != 0 {
		t.Fatal("the same failed registration was granted again")
	}
}
