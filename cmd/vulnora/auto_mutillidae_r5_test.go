package main

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"testing"
	"time"
)

func TestMutillidaeAutoR5PlanBounded(t *testing.T) {
	t.Setenv("VULNORA_TEST_MUT_USER_R5", "demo")
	t.Setenv("VULNORA_TEST_MUT_PASS_R5", "test")
	o := autoMutR5Options{Target: "http://192.168.28.130/mutillidae/", Scope: "path", UserEnv: "VULNORA_TEST_MUT_USER_R5", PasswordEnv: "VULNORA_TEST_MUT_PASS_R5", Active: true, Authorized: true, Timeout: 5 * time.Second, MaxRequests: 160, MaxActiveRequests: 32}
	if p := selectAutomaticMutR5(o); !p.Eligible || !p.Enabled {
		t.Fatalf("approved DNS plan skipped %+v", p)
	}
	o.Timeout = 45 * time.Second
	if p := selectAutomaticMutR5(o); !p.Enabled {
		t.Fatalf("45s approved timeout rejected: %+v", p)
	}
	o.Timeout = 46 * time.Second
	if p := selectAutomaticMutR5(o); p.Enabled || p.Reason != "Mutillidae DNS verifier requires 1s..45s timeout" {
		t.Fatalf("timeout over 45s accepted: %+v", p)
	}
	o.Timeout = 5 * time.Second
	o.MaxActiveRequests = 16
	if selectAutomaticMutR5(o).Enabled {
		t.Fatal("unbudgeted Mutillidae R5 accepted")
	}
	o.MaxActiveRequests = 32
	o.SecurityLevel = "5"
	if selectAutomaticMutR5(o).Enabled {
		t.Fatal("secure security-level initialization must skip insecure DNS verifier")
	}
	o.SecurityLevel = ""
	o.Target = "http://example.org/mutillidae/"
	if selectAutomaticMutR5(o).Eligible {
		t.Fatal("public target admitted")
	}
}
func TestMutR5InapplicableReport(t *testing.T) {
	report := scanner.Report{Target: "http://127.0.0.1/mutillidae/", Status: "completed", AuthStatus: "not-configured"}
	runAutomaticMutR5(context.Background(), &report, autoMutR5Plan{Enabled: true, Eligible: true}, "unused", "unused", 5*time.Second)
	if len(report.Findings) != 0 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "not_assessed" || report.Stats.RequestsTotal != 0 {
		t.Fatalf("unexpected R5 activation %+v", report.ParameterAssessments)
	}
}
