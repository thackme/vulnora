package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestV04PHPInfoVerifiedAndEmptyParameter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/dvwa/" {
			w.Write([]byte(`<a href="/dvwa/phpinfo.php">Info</a><a href="/dvwa/?=blank">Blank</a>`))
			return
		}
		if r.URL.Path == "/dvwa/phpinfo.php" {
			w.Write([]byte(`<html><title>phpinfo()</title><h1>PHP Version 8.2.0</h1></html>`))
			return
		}
		w.Write([]byte("OK"))
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/dvwa/", RulesDir: t.TempDir(), Scope: "path", MaxPages: 5})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Findings {
		if f.RuleID == "phpinfo-verified" && f.Status == "confirmed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected verified phpinfo: %+v", r.Findings)
	}
	for _, ep := range r.Endpoints {
		for _, n := range ep.Parameters {
			if n == "" {
				t.Fatalf("empty parameter in %+v", ep)
			}
		}
	}
}

func TestV04ReflectionIsNotClaimedAsXSS(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/app/" {
			w.Write([]byte(`<a href="/app/search.php?q=original">Search</a>`))
			return
		}
		w.Write([]byte(`<html><div>` + r.URL.Query().Get("q") + `</div></html>`))
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/app/", RulesDir: t.TempDir(), Scope: "path", MaxPages: 3, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Stats.ActiveRequests != 1 {
		t.Fatalf("expected one active request: %+v", r.Stats)
	}
	found := false
	for _, f := range r.Findings {
		if f.RuleID == "input-reflection" {
			found = true
			if f.Status != "potential" || strings.Contains(strings.ToLower(f.Evidence), "confirmed xss") {
				t.Fatalf("overclaim: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("no reflection finding: %+v; calls=%d", r.Findings, calls)
	}
}
func TestV04NoExternalLinksProbed(t *testing.T) {
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("contacted external site") }))
	defer external.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<a href="` + external.URL + `/?q=x">out</a><a href="/?q=inside">in</a>`))
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", RulesDir: t.TempDir(), Active: true, MaxPages: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, checked := range r.Checked {
		u, _ := url.Parse(checked)
		if u.Host != mustURL(srv.URL).Host {
			t.Fatalf("out-of-scope crawl %s", checked)
		}
	}
}
