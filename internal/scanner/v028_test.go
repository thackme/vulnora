package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV028ApprovedFormPreservesFieldsAndPassiveBlocks(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path != "/approved-form.php" {
			fmt.Fprint(w, "home")
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		posts++
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(400)
			return
		}
		if r.FormValue("csrf") != "LAB_TOKEN_ONLY_2026" || r.FormValue("mode") != "preview" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, "Preview: "+r.FormValue("note"))
	}))
	defer srv.Close()
	wf, err := os.ReadFile("../../examples/approved-form/preserve.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "form.yaml"), wf, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 5, RulesDir: t.TempDir(), WorkflowsDir: dir, DisableAutoProbes: true}
	r, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || len(r.Observations) != 0 {
		t.Fatalf("passive POST not blocked: posts=%d obs=%d", posts, len(r.Observations))
	}
	cfg.Active = true
	r, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 2 || len(r.Observations) != 1 || r.Stats.ActiveRequests != 2 || r.Stats.Errors != 0 {
		t.Fatalf("unexpected result: posts=%d obs=%d active=%d errs=%d", posts, len(r.Observations), r.Stats.ActiveRequests, r.Stats.Errors)
	}
	if !strings.Contains(r.Observations[0].Name, "preserved") {
		t.Fatalf("wrong observation: %+v", r.Observations)
	}
}
