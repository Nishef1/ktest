package mozilla

import (
	"fmt"
	"testing"
)

func TestAutomaticConsidersEveryCountry(t *testing.T) {
	var countries []Country
	for i := 0; i < 30; i++ {
		code := fmt.Sprintf("%c%c", 'A'+i/26, 'A'+i%26)
		var cities []City
		for j := 0; j < 3; j++ {
			cities = append(cities, City{Hosts: []Candidate{{CountryCode: code, Hostname: fmt.Sprintf("%s-%d", code, j)}}})
		}
		countries = append(countries, Country{Code: code, Cities: cities})
	}
	seen := map[string]bool{}
	pool := candidatePool(countries, "")
	for _, c := range pool {
		seen[c.CountryCode] = true
	}
	if len(seen) != 30 || len(pool) != maxProbedServers {
		t.Fatalf("%d countries from %d servers", len(seen), len(pool))
	}
	if only := candidatePool(countries, "bd"); len(only) != 3 || only[0].CountryCode != "BD" {
		t.Fatalf("one country: %+v", only)
	}
}
