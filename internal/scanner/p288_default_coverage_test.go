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

// P288: A default-catalog active scan may discover upload, serialization,
// and login controls, but must never infer permission to submit them.
func TestP288AutomaticR3R4R8SurfacesAreReadOnly(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			posts++
			http.Error(w, "POST forbidden", 405)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><form method="POST" action="/upload.php" enctype="multipart/form-data"><input name="file" type="file"></form><form method="POST" action="/login.php"><input name="username"><input name="password" type="password"></form><form method="GET" action="/decode.php"><input name="serialized_object"></form></html>`)
	}))
	defer server.Close()
	report, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 40, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || report.Stats.ActiveRequests != 0 {
		t.Fatalf("discovery triggered mutation: posts=%d active=%d", posts, report.Stats.ActiveRequests)
	}
	expected := map[string]bool{"r3-upload-form-surface": false, "r4-serialization-input-surface": false, "r8-authentication-form-surface": false}
	for _, o := range report.WorkflowOutcomes {
		if _, ok := expected[o.ID]; ok {
			if o.Outcome != "applicability_observed" {
				t.Fatalf("%s: %s", o.ID, o.Outcome)
			}
			expected[o.ID] = true
		}
	}
	for id, seen := range expected {
		if !seen {
			t.Errorf("missing default-catalog applicability outcome %s", id)
		}
	}
	for _, f := range report.Findings {
		if _, ok := expected[f.RuleID]; ok {
			t.Fatalf("form applicability incorrectly confirmed finding: %+v", f)
		}
	}
}

func TestP288AutomaticR8FailClosedWithUnverifiedCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/protected" && strings.Contains(r.Header.Get("Cookie"), "session=valid") {
			fmt.Fprint(w, "APPROVED_PROTECTED_MARKER")
			return
		}
		fmt.Fprint(w, "public login")
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, cookie string
		verified     bool
	}{{"valid", "session=valid", true}, {"invalid", "session=invalid", false}} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Cookie: tc.cookie, SessionVerifyURL: srv.URL + "/protected", SessionVerifyMarker: "APPROVED_PROTECTED_MARKER", DisableAutoProbes: true, MaxPages: 1, MaxRequests: 30, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.verified {
				if r.AuthStatus != "session-verification-failed" {
					t.Fatalf("invalid session not rejected: %s", r.AuthStatus)
				}
				for _, f := range r.Findings {
					if strings.HasPrefix(f.RuleID, "r8-") {
						t.Fatalf("unverified session generated finding: %+v", f)
					}
				}
				return
			}
			found := false
			for _, o := range r.WorkflowOutcomes {
				if o.ID == "r8-session-access-evidence" {
					found = true
					if (o.Outcome == "applicability_observed") != tc.verified {
						t.Fatalf("unverified session accepted: %+v", o)
					}
				}
			}
			if !found {
				t.Fatal("no R8 ledger entry")
			}
			for _, f := range r.Findings {
				if strings.HasPrefix(f.RuleID, "r8-") {
					t.Fatalf("session evidence became vulnerability: %+v", f)
				}
			}
		})
	}
}
