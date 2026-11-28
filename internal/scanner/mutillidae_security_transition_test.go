package scanner

import (
	"context"
	"testing"
	"time"
)

func TestMutNextSecurityLevel(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{"0", "1", true}, {"1", "5", true}, {"5", "0", true}, {"unknown", "", false},
	} {
		got, ok := mutNextSecurityLevel(tc.from)
		if got != tc.to || ok != tc.ok {
			t.Errorf("next(%q) = (%q,%t), want (%q,%t)", tc.from, got, ok, tc.to, tc.ok)
		}
	}
}

// Exercise the real scanner gate and the verified 5 -> 0 transition.
func TestMutillidaeSecurityLevel0ToggleVerified(t *testing.T) {
	srv, level := mutSecurityFixture(t, false)
	defer srv.Close()
	t.Setenv("MUT_AUTO_USER", "allowed")
	t.Setenv("MUT_AUTO_PASS", mutTestPassword)
	cfg := Config{Target: srv.URL + "/mutillidae/", Scope: "path", RulesDir: "../../checks", WorkflowsDir: "../../workflows", Timeout: time.Second, MaxPages: 1, MaxRequests: 40, Active: true, AuthorizeLab: true, DisableAutoProbes: true, MutillidaeUserEnv: "MUT_AUTO_USER", MutillidaePasswordEnv: "MUT_AUTO_PASS", MutillidaeSecurityLevel: "5"}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("prepare level 5: %v", err)
	}
	if *level != 5 {
		t.Fatalf("prepare level 5, got %d", *level)
	}
	cfg.MutillidaeSecurityLevel = "0"
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if *level != 0 || report.MutillidaeSecurity == nil || report.MutillidaeSecurity.VerifiedLevel != "0" || report.MutillidaeSecurity.Toggles != 1 || report.MutillidaeSecurity.Status != "verified" {
		t.Fatalf("level zero transition failed: level=%d diagnostic=%+v", *level, report.MutillidaeSecurity)
	}
}
