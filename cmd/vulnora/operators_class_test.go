package main

import "testing"

func TestValidOperatorClass(t *testing.T) {
	for _, c := range []string{"", "passive", "build", "request", "active"} {
		if !validOperatorClass(c) {
			t.Errorf("class %q should be valid", c)
		}
	}
	for _, c := range []string{"bogus", "Passive", "all", "verify", " "} {
		if validOperatorClass(c) {
			t.Errorf("class %q should be rejected", c)
		}
	}
}
