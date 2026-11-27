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

// P387: automatic root discovery may authorize only the exact controlled
// loopback fixture; discovering an unrelated page never authorizes probing.
func TestP387AutomaticR5LoopbackFixture(t *testing.T) {
	for _, tc := range []struct {
		name      string
		link      bool
		authorize bool
		want      bool
	}{
		{"discovered_approved", true, true, true},
		{"not_discovered", false, true, false},
		{"not_authorized", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var controls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.Header().Set("Content-Type", "text/html")
					if tc.link {
						_, _ = w.Write([]byte(`<a href="/command-vulnerable.php?input=VULNORA_CMD_BASE">fixture</a>`))
					} else {
						_, _ = w.Write([]byte("no fixture"))
					}
					return
				}
				if r.URL.Path != "/command-vulnerable.php" {
					http.NotFound(w, r)
					return
				}
				val := r.URL.Query().Get("input")
				if r.URL.Query().Has("input") {
					controls.Add(1)
				}
				switch val {
				case "VULNORA_CMD_BASE":
					_, _ = w.Write([]byte("VULNORA_CMD_BASE"))
				case "VULNORA_CMD_UNRELATED":
					_, _ = w.Write([]byte("VULNORA_CMD_UNRELATED"))
				case "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026":
					_, _ = w.Write([]byte("VULNORA_CMD_BASE\nVULNORA_CMD_EXEC_2026"))
				default:
					http.Error(w, "unsupported", 422)
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			data, err := os.ReadFile(filepath.Join("..", "..", "workflows", "php-controlled-command-vulnerable.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "command.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{
				Target: srv.URL + "/", Scope: "path", Active: true, AuthorizeLab: tc.authorize,
				DisableAutoProbes: true, MaxPages: 4, MaxRequests: 30, MaxActiveRequests: 15,
				RulesDir: t.TempDir(), WorkflowsDir: dir,
			})
			if err != nil {
				t.Fatal(err)
			}
			verified := false
			for _, f := range report.Findings {
				if f.RuleID == "php-controlled-command-vulnerable" && f.Status == "confirmed" && f.ExploitabilityStatus == "bounded_effect_verified" && strings.Contains(f.VerifiedEffect, "bounded command") {
					verified = true
				}
			}
			if verified != tc.want {
				t.Fatalf("verified=%v want=%v, findings=%+v skips=%+v", verified, tc.want, report.Findings, report.SkippedWorkflows)
			}
			if !tc.want && controls.Load() > 1 {
				t.Fatalf("unexpected active R5 requests: %d", controls.Load())
			}
		})
	}
}
