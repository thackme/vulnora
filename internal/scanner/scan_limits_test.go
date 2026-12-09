package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// linkedSite serves /app/ linking to n pages, each also linking back.
func linkedSite(n int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, `<a href="/app/p%d.php">p%d</a>`, i, i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
}

func TestScanLimitsMaxPagesDefaultAndUnlimited(t *testing.T) {
	srv := linkedSite(25)
	defer srv.Close()
	run := func(pages int) Report {
		t.Helper()
		rep, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), MaxPages: pages})
		if err != nil {
			t.Fatalf("MaxPages=%d: %v", pages, err)
		}
		return rep
	}
	if got := len(run(0).Checked); got != DefaultMaxPages {
		t.Fatalf("zero MaxPages should use default %d, crawled %d", DefaultMaxPages, got)
	}
	if got := len(run(5).Checked); got != 5 {
		t.Fatalf("MaxPages=5 crawled %d", got)
	}
	if got := len(run(UnlimitedPages).Checked); got != 26 {
		t.Fatalf("UnlimitedPages should crawl every in-scope page (26), crawled %d", got)
	}
}

func TestScanLimitsRejectInvalidValues(t *testing.T) {
	base := Config{Target: "http://127.0.0.1:1/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir()}
	for name, mutate := range map[string]func(*Config){
		"pages below unlimited sentinel": func(c *Config) { c.MaxPages = -2 },
		"negative requests":              func(c *Config) { c.MaxRequests = -1 },
		"active above hard cap":          func(c *Config) { c.MaxActiveRequests = MaxActiveRequestsCap + 1 },
		"negative active":                func(c *Config) { c.MaxActiveRequests = -1 },
		"active over 20 with unlimited requests": func(c *Config) {
			c.MaxActiveRequests, c.Active, c.AuthorizeLab = 40, true, true
		},
	} {
		cfg := base
		mutate(&cfg)
		if _, err := Run(context.Background(), cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestScanLimitsUnlimitedActive(t *testing.T) {
	srv := linkedSite(3)
	defer srv.Close()
	base := Config{Target: srv.URL + "/app/", RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), UnlimitedActive: true}
	if _, err := Run(context.Background(), base); err == nil {
		t.Fatal("unlimited active without -active -authorize-lab -scope path must be refused")
	}
	cfg := base
	cfg.Active, cfg.AuthorizeLab, cfg.Scope, cfg.DisableAutoProbes = true, true, "path", true
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("approved unlimited active scan failed: %v", err)
	}
}
