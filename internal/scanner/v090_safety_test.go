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

func TestV090StateChangingQueryNeverDispatched(t *testing.T) {
	hits := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="index.php?do=toggle-security&page=home.php">toggle</a><a href="index.php?page=next.php">next</a>`)
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/mutillidae/index.php?page=home.php", RulesDir: t.TempDir(), Scope: "path", MaxPages: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, hit := range hits {
		if strings.Contains(hit, "toggle-") {
			t.Fatalf("unsafe GET dispatched: %s", hit)
		}
	}
	if len(hits) < 2 || rep.Stats.RequestsTotal != len(hits) {
		t.Fatalf("unexpected requests %v %+v", hits, rep.Stats)
	}
}

func TestV090ExplicitFICandidateAndRequestCeiling(t *testing.T) {
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="index.php?do=toggle-enforce-ssl&page=home.php">unsafe</a><a href="index.php?page=other.php">other</a>`)
		if r.URL.Query().Get("page") == "vulnora_portability_canary.txt" {
			fmt.Fprint(w, "<div>VULNORA_MUTILLIDAE_FILE_PROOF_2026</div>")
		}
	}))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/mutillidae/index.php?page=home.php", RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"fi-canary"}, Scope: "path", MaxPages: 1, MaxRequests: 10, Active: true, AuthorizeLab: true, DisableAutoProbes: true, FICanary: "vulnora_portability_canary.txt", FIMarker: "VULNORA_MUTILLIDAE_FILE_PROOF_2026"}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Status != "confirmed" || rep.Findings[0].URL != cfg.Target {
		t.Fatalf("wrong finding: %+v", rep.Findings)
	}
	for _, hit := range hits {
		if strings.Contains(hit, "do=") || strings.Contains(hit, "other.php") {
			t.Fatalf("unexpected FI target: %s", hit)
		}
	}
	if rep.Stats.RequestsTotal > 10 {
		t.Fatalf("request ceiling broken: %+v", rep.Stats)
	}
	// Force a hard transport limit (including redirects and every workflow request).
	cfg.MaxRequests = 1
	hits = nil
	limited, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if limited.Stats.RequestsTotal != 1 || len(hits) != 1 || limited.Status != "partial" || len(limited.Findings) != 0 {
		t.Fatalf("budget not fail-closed: %+v hits=%v", limited, hits)
	}
}

func TestV090RejectExplicitUnsafeTarget(t *testing.T) {
	_, err := Run(context.Background(), Config{Target: "http://127.0.0.1/mutillidae/index.php?do=toggle-hints&page=home.php", RulesDir: t.TempDir()})
	if err == nil {
		t.Fatal("unsafe target accepted")
	}
}
