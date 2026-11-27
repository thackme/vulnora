package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestP389R8AuthorizationAutoSelectionAndFailClosed(t *testing.T) {
	for _, approved := range []bool{false, true} {
		t.Run(map[bool]string{false: "unapproved", true: "approved"}[approved], func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				switch r.URL.Path {
				case "/":
					fmt.Fprint(w, `<a href="/r8-authorization-vulnerable.php">control</a>`)
				case "/r8-authorization-vulnerable.php", "/r8-authorization-secure.php":
					_, cookie := r.Cookie("R8_TEST")
					if r.URL.Query().Get("action") == "login" && r.Method == "POST" {
						http.SetCookie(w, &http.Cookie{Name: "R8_TEST", Value: "alice", Path: "/"})
						fmt.Fprint(w, "VULNORA_R8_ALICE_LOGGED_IN")
						return
					}
					if cookie != nil {
						w.WriteHeader(401)
						return
					}
					if r.URL.Query().Get("owner") == "alice" {
						fmt.Fprint(w, "VULNORA_R8_ALICE_PRIVATE_DUMMY_MARKER")
						return
					}
					if r.URL.Path == "/r8-authorization-secure.php" {
						w.WriteHeader(403)
						return
					}
					fmt.Fprint(w, "VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER")
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			if !strings.HasPrefix(server.URL, "http://127.0.0.1:") {
				t.Skip("requires loopback listener")
			}
			if approved {
				t.Setenv("VULNORA_R8_AUTHZ_APPROVED", "YES")
			} else {
				t.Setenv("VULNORA_R8_AUTHZ_APPROVED", "")
			}
			report, e := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 3, MaxRequests: 32, MaxActiveRequests: 16, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"r8-controlled-authorization"}})
			if e != nil {
				t.Fatal(e)
			}
			matched := 0
			for _, f := range report.Findings {
				if f.RuleID == "r8-controlled-authorization" && f.Status == "confirmed" && f.ExploitabilityStatus == "bounded_effect_verified" {
					matched++
				}
			}
			if approved {
				if matched != 1 || report.Stats.ActiveRequests != 8 {
					t.Fatalf("expected bounded verified finding, matched=%d stats=%+v", matched, report.Stats)
				}
			} else {
				if matched != 0 || report.Stats.ActiveRequests != 0 || requests > 3 {
					t.Fatalf("unapproved R8 fixture made requests or claims: matched=%d requests=%d stats=%+v", matched, requests, report.Stats)
				}
			}
		})
	}
}
