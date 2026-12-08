package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// New R8 definition must fail closed on ordinary scanner runs, even if -active is set.
func TestPatch20R8LifecycleNoImplicitLogout(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++; fmt.Fprint(w, "public") }))
	defer server.Close()
	cfg := Config{Target: server.URL + "/r8-session-fixture.php", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxRequests: 12, MaxPages: 1, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"r8-controlled-session-lifecycle"}}
	t.Setenv("VULNORA_R8_LIFECYCLE_APPROVED", "")
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if requests > 1 {
		t.Fatalf("unauthorized lifecycle made %d requests", requests)
	}
	if report.Stats.WorkflowsSkipped != 1 || report.Stats.ActiveRequests != 0 {
		t.Fatalf("R8 workflow must remain skipped %+v", report.Stats)
	}
	if len(report.Findings) != 0 || len(report.Observations) != 0 {
		t.Fatal("unapproved lifecycle fabricated evidence")
	}
}

func TestPatch20R8LifecycleApprovedFixture(t *testing.T) {
	sessions := map[string]bool{}
	nextID := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/r8-session-fixture.php" {
			http.NotFound(w, r)
			return
		}
		cookie, _ := r.Cookie("VULNORA_R8_SID")
		id := ""
		if cookie != nil {
			id = cookie.Value
		}
		if id == "" {
			nextID++
			id = fmt.Sprintf("test-%d", nextID)
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		switch r.URL.Query().Get("action") {
		case "login":
			nextID++
			newID := fmt.Sprintf("test-%d", nextID)
			delete(sessions, id)
			sessions[newID] = true
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: newID, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
			fmt.Fprint(w, "VULNORA_R8_LOGIN_SUCCESS")
		case "logout":
			delete(sessions, id)
			http.SetCookie(w, &http.Cookie{Name: "VULNORA_R8_SID", Value: "", Path: "/", MaxAge: -1})
			fmt.Fprint(w, "VULNORA_R8_LOGOUT_SUCCESS")
		default:
			if !sessions[id] {
				w.WriteHeader(401)
				fmt.Fprint(w, "DENIED")
				return
			}
			fmt.Fprint(w, "VULNORA_R8_AUTHORIZED_MARKER")
		}
	}))
	defer srv.Close()
	t.Setenv("VULNORA_R8_LIFECYCLE_APPROVED", "YES")
	cfg := Config{Target: srv.URL + "/r8-session-fixture.php", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 16, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"r8-controlled-session-lifecycle"}}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.WorkflowRequests != 7 || report.Stats.WorkflowsExecuted != 1 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "controls_observed" || len(report.Observations) != 1 || len(report.Findings) != 0 {
		t.Fatalf("unexpected R8 report %+v", report)
	}
}
