package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Distinct query values on the same path must not consume multiple
// automatic reflection requests for the same parameter.
func TestP366ReflectionTriagesEachPathParameterOnce(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/echo.php?message=one&lang=en">one</a><a href="/echo.php?message=two&lang=fr">two</a>`)
		case "/echo.php":
			if len(r.URL.Query().Get("message")) > len("two") {
				attempts++
			}
			fmt.Fprint(w, r.URL.Query().Get("message"))
		}
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true,
		MaxPages: 3, MaxRequests: 30, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("same parameter probed %d times; want 1", attempts)
	}
	if report.Stats.ActiveRequests > 20 || report.Stats.RequestsTotal > 30 {
		t.Fatalf("budget: %+v", report.Stats)
	}
}

// A submit button or disabled text box is not an independent GET attack surface.
func TestP366ReflectionSkipsNonTestableGETControls(t *testing.T) {
	attempts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<form method="GET" action="/echo.php"><input type="text" name="message"><input type="text" name="inactive" disabled><input type="submit" name="Send" value="Send"><input type="hidden" name="nonce" value="constant"></form>`)
		} else if r.URL.Path == "/echo.php" {
			for k := range r.URL.Query() {
				attempts[k]++
			}
			fmt.Fprint(w, r.URL.Query().Get("message"))
		}
	}))
	defer srv.Close()
	_, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true,
		MaxPages: 1, MaxRequests: 30, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if attempts["message"] != 1 {
		t.Fatalf("text input must be triaged once: %+v", attempts)
	}
	for _, name := range []string{"Send", "inactive", "nonce"} {
		if attempts[name] != 0 {
			t.Fatalf("non-testable control %s probed: %+v", name, attempts)
		}
	}
}
