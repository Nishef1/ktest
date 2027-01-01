package main

import "testing"

func TestEveryMenuChoiceIsListedOnce(t *testing.T) {
	keys, names := map[string]bool{}, map[string]bool{}
	for _, section := range menuSections {
		for _, item := range section.items {
			if keys[item.key] || names[item.name] {
				t.Errorf("repeated: %s %s", item.key, item.name)
			}
			keys[item.key], names[item.name] = true, true
		}
	}
}
