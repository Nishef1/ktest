package lantern

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureDeviceIDPersistsHex16(t *testing.T) {
	dir := t.TempDir()
	first, err := EnsureDeviceID(dir)
	if err != nil {
		t.Fatalf("EnsureDeviceID: %v", err)
	}
	if len(first) != 16 || !isHex(first) {
		t.Fatalf("expected 16 lowercase hex chars, got %q", first)
	}
	second, err := EnsureDeviceID(dir)
	if err != nil || second != first {
		t.Fatalf("expected persisted ID %q, got %q (err=%v)", first, second, err)
	}
}

func TestNormalizeCountry(t *testing.T) {
	for _, empty := range []string{"", "auto", "ANY", "123", "D"} {
		if got := NormalizeCountry(empty); got != "" {
			t.Fatalf("NormalizeCountry(%q) = %q, want empty", empty, got)
		}
	}
	if got := NormalizeCountry(" nl "); got != "NL" {
		t.Fatalf("NormalizeCountry(' nl ') = %q, want NL", got)
	}
}

func TestFindBinary(t *testing.T) {
	dir := t.TempDir()
	names := BinaryNames()
	target := filepath.Join(dir, names[0])
	if err := os.WriteFile(target, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := FindBinary(t.TempDir(), dir); got != target {
		t.Fatalf("FindBinary = %q, want %q", got, target)
	}
	if got := FindBinary(t.TempDir()); got != "" {
		t.Fatalf("expected empty when missing, got %q", got)
	}
}
