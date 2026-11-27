package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestP366PrivateLabActiveBudgetAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, target       string
		active, authorized bool
		scope              string
		total, activeCap   int
		wantError          bool
	}{
		{"public-ip", "http://8.8.8.8/lab/", true, true, "path", 150, 24, true},
		{"not-authorized", "http://127.0.0.1/lab/", true, false, "path", 150, 24, true},
		{"inactive", "http://127.0.0.1/lab/", false, true, "path", 150, 24, true},
		{"unbounded-http", "http://127.0.0.1/lab/", true, true, "path", 0, 24, true},
		{"host-scope", "http://127.0.0.1/lab/", true, true, "host", 150, 24, true},
		{"excessive", "http://127.0.0.1/lab/", true, true, "path", 150, 33, true},
		{"negative", "http://127.0.0.1/lab/", true, true, "path", 150, -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(context.Background(), Config{Target: tc.target, Active: tc.active, AuthorizeLab: tc.authorized, Scope: tc.scope, MaxRequests: tc.total, MaxActiveRequests: tc.activeCap})
			if (err != nil) != tc.wantError {
				t.Fatalf("error=%v wantError=%v", err, tc.wantError)
			}
		})
	}
}

func TestP366PrivateLabActiveBudgetEnforcedAcrossReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/lab/" {
			for i := 0; i < 30; i++ {
				fmt.Fprintf(w, `<a href="/lab/echo%d.php?p%d=a">link</a>`, i, i)
			}
			return
		}
		fmt.Fprintf(w, "<html>%s</html>", r.URL.RawQuery)
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name     string
		cap      int
		expected int
	}{{"default", 0, 20}, {"explicit-private", 24, 24}} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Active: true, AuthorizeLab: true, Scope: "path", MaxPages: 1, MaxRequests: 100, MaxActiveRequests: tc.cap, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			if r.Stats.ActiveRequests != tc.expected {
				t.Fatalf("active requests=%d expected=%d", r.Stats.ActiveRequests, tc.expected)
			}
			if r.Stats.RequestsTotal > 100 {
				t.Fatalf("total budget exceeded: %+v", r.Stats)
			}
			for _, f := range r.Findings {
				if strings.Contains(strings.ToLower(f.Name), "xss") && f.Status == "confirmed" {
					t.Fatalf("reflection alone confirmed XSS: %+v", f)
				}
			}
		})
	}
}
