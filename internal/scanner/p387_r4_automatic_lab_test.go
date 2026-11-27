package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestP387AutomaticR4LoopbackFixture(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		link, authorize, want bool
	}{
		{"discovered_approved", true, true, true},
		{"not_discovered", false, true, false},
		{"not_authorized", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.Header().Set("Content-Type", "text/html")
					if tc.link {
						_, _ = w.Write([]byte(`<a href="/deser-vulnerable.php?data=safe">lab</a>`))
					} else {
						_, _ = w.Write([]byte("no fixture"))
					}
					return
				}
				if r.URL.Path != "/deser-vulnerable.php" {
					http.NotFound(w, r)
					return
				}
				if r.URL.Query().Has("data") {
					probes.Add(1)
				}
				switch r.URL.Query().Get("data") {
				case `s:4:"safe";`:
					_, _ = w.Write([]byte("VULNORA_SAFE_SCALAR"))
				case `O:16:"VulnoraLabCanary":0:{}`:
					_, _ = w.Write([]byte("VULNORA_WAKEUP_LAB_ONLY"))
				case "VULNORA_MALFORMED_CONTROL":
					http.Error(w, "INVALID_INPUT", 422)
				default:
					_, _ = w.Write([]byte("baseline"))
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "php-controlled-deserialization-vulnerable.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "deser.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, AuthorizeLab: tc.authorize, DisableAutoProbes: true, MaxPages: 4, MaxRequests: 30, MaxActiveRequests: 15, RulesDir: t.TempDir(), WorkflowsDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			verified := false
			for _, f := range report.Findings {
				if f.RuleID == "php-controlled-deserialization-vulnerable" && f.Status == "confirmed" && f.ExploitabilityStatus == "bounded_effect_verified" && strings.Contains(f.VerifiedEffect, "__wakeup") {
					verified = true
				}
			}
			if verified != tc.want {
				t.Fatalf("verified=%v want=%v findings=%+v skipped=%+v", verified, tc.want, report.Findings, report.SkippedWorkflows)
			}
			if !tc.want && probes.Load() > 1 {
				t.Fatalf("unexpected R4 requests: %d", probes.Load())
			}
		})
	}
}
