package corelog

import (
	"strings"
	"testing"
)

func TestLevelDecidesWhatIsKept(t *testing.T) {
	defer func() { SetLevel("warning"); Clear() }()
	Clear()
	SetLevel("warning")
	Add("info", "route", "hidden")
	Add("error", "route", "shown")
	if text := Text(); strings.Contains(text, "hidden") || !strings.Contains(text, "shown") {
		t.Fatalf("wrong lines kept: %q", text)
	}
	SetLevel("nonsense")
	if Level() != "warning" {
		t.Fatal("an unknown level was accepted")
	}
	SetLevel("none")
	Clear()
	Add("error", "route", "x")
	_, _ = (&Writer{}).Write([]byte("core line\n"))
	if Text() != "" {
		t.Fatal("the log was written while it is off")
	}
}

func TestLogStaysBoundedAndKeepsWholeLines(t *testing.T) {
	defer Clear()
	Clear()
	w := &Writer{}
	for range 4000 {
		_, _ = w.Write([]byte("half "))
		_, _ = w.Write([]byte(strings.Repeat("a", 60) + "\n"))
	}
	text := Text()
	if len(text) > limit || !strings.HasPrefix(text, "half ") || !strings.HasSuffix(text, "\n") {
		t.Fatalf("unbounded or broken log: %d bytes", len(text))
	}
}
