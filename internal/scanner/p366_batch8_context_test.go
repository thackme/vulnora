package scanner

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestP366Batch8InertMarkupClassification(t *testing.T) {
	token := "vulnoraTEST"
	for _, tc := range []struct{ name, body, expected string }{
		{"literal", "<div>" + token + "<vulnora-check></div>", "without escaping"},
		{"encoded", "<div>" + token + "&lt;vulnora-check&gt;</div>", "appear escaped"},
		{"ambiguous", "<div>" + token + "</div>", "indeterminate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reflectionContextResult(tc.body, token); !strings.Contains(got, tc.expected) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestP366Batch8ReflectionEncodingEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name    string
		escaped bool
		reason  string
	}{
		{"literal", false, "without escaping"}, {"escaped", true, "appear escaped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				if r.URL.Path == "/app/" {
					fmt.Fprint(w, `<form method="GET" action="/app/search"><input name="q" type="text"></form>`)
					return
				}
				value := r.URL.Query().Get("q")
				if tc.escaped {
					value = html.EscapeString(value)
				}
				fmt.Fprint(w, "<html><div>"+value+"</div></html>")
			}))
			defer srv.Close()
			rep, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: 3, MaxRequests: 10, Active: true})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, a := range rep.ParameterAssessments {
				if a.Workflow == "automatic-reflection-triage" && a.Parameter == "q" {
					if a.Outcome != "observed" || !strings.Contains(a.Reason, tc.reason) {
						t.Fatalf("wrong assessment: %+v", a)
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("missing context assessment: %+v", rep.ParameterAssessments)
			}
			for _, f := range rep.Findings {
				if f.RuleID == "input-reflection" && f.Status != "potential" {
					t.Fatalf("reflection must remain potential: %+v", f)
				}
			}
		})
	}
}
