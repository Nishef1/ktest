package splitpreset

import (
	"strings"
	"testing"
)

func TestBundledIranDataset(t *testing.T) {
	d, err := parseDataset(bundledData, bundledSHA)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(bundledData, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name := strings.TrimPrefix(line, ".")
		if !d.Matches(name) || !d.Matches("www."+name) {
			t.Fatal("missing upstream rule", name)
		}
		count++
	}
	if count != 57557 || len(d.Names()) != count {
		t.Fatal("dataset incomplete", count, len(d.Names()))
	}
	for _, name := range []string{"google.com", "youtube.com", "github.com", "nottorob.com", "torob.com.example", "bank.ir.example"} {
		if d.Matches(name) {
			t.Fatal("unexpected direct domain", name)
		}
	}
	if !d.Matches("bank.ir") {
		t.Fatal("missing Iran TLD")
	}
	if _, err := parseDataset(bundledData+"bad", bundledSHA); err == nil {
		t.Fatal("corrupt database accepted")
	}
}

func TestIranPresetOptIn(t *testing.T) {
	custom := "example.com"
	if IranDomains(custom, false) != custom || IranDomains(custom, true) != Marker+","+custom {
		t.Fatal("unexpected preset expansion")
	}
}
