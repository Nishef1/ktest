package splitpreset

import (
	"strings"
	"testing"
)

func TestIranPresetOptIn(t *testing.T) {
	custom := "example.com"
	if IranDomains(custom, false) != custom {
		t.Fatal("disabled preset modified rules")
	}
	got := IranDomains(custom, true)
	for _, name := range []string{"*.ir", "digikala.com", "*.digikala.com", custom} {
		if !strings.Contains(","+got+",", ","+name+",") {
			t.Fatal("missing rule", name)
		}
	}
}
