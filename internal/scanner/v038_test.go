package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestV038FullChainAndIndependentNegativeControls(t *testing.T) {
	const token = "8be31ad5407c2f906e11ba89"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/":
			w.Write([]byte("VULNORA_LAB_HOME"))
		case "/chain/read-vulnerable.php", "/chain/read-secure.php":
			page := r.URL.Query().Get("page")
			if page == "" {
				w.Write([]byte("VULNORA_CHAIN_DEFAULT"))
				return
			}
			if r.URL.Path == "/chain/read-secure.php" {
				w.WriteHeader(403)
				w.Write([]byte("PATH_NOT_ALLOWED"))
				return
			}
			if page == "../../chain-private/chain-key.txt" {
				w.Write([]byte("VULNORA_CHAIN_KEY:" + token))
				return
			}
			w.WriteHeader(422)
		case "/chain/sql-vulnerable.php", "/chain/sql-secure.php":
			if r.URL.Query().Get("gate") != token {
				w.WriteHeader(403)
				w.Write([]byte("CHAIN_GATE_DENIED"))
				return
			}
			item := r.URL.Query().Get("item")
			if item == "" {
				w.WriteHeader(422)
				return
			}
			if item == "1" || item == "1 AND 1=1" && r.URL.Path == "/chain/sql-vulnerable.php" {
				w.Write([]byte("VULNORA_SQL_ROW_LAB"))
				return
			}
			w.Write([]byte("VULNORA_SQL_NO_ROW"))
		default:
			w.WriteHeader(404)
		}
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	cases := []struct {
		dir, status, stageOne, stageTwo string
		requests                        int
	}{
		{"php-cross-chain", "verified", "verified", "verified", 5},
		{"php-cross-chain-secure-read", "blocked", "not_verified", "not_assessed", 1},
		{"php-cross-chain-secure-sql", "blocked", "verified", "not_verified", 5},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			root := filepath.Join("..", "..")
			report, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: filepath.Join(root, "examples", tc.dir), RequireWorkflows: true, Active: true, DisableAutoProbes: true, MaxPages: 1})
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != "completed" || len(report.Errors) != 0 || len(report.ChainAssessments) != 1 {
				t.Fatalf("bad chain result: %+v", report)
			}
			chain := report.ChainAssessments[0]
			if chain.Status != tc.status || chain.StageOne != tc.stageOne || chain.StageTwo != tc.stageTwo {
				t.Fatalf("bad stage outcomes %+v", chain)
			}
			if report.Stats.ActiveRequests != tc.requests {
				t.Fatalf("active requests: %d, expected %d", report.Stats.ActiveRequests, tc.requests)
			}
			b, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), token) {
				t.Fatal("intermediate token leaked in report")
			}
			if len(report.Findings) != 0 {
				t.Fatalf("chain incorrectly counted as a vulnerability: %+v", report.Findings)
			}
		})
	}
	// Consent gate prevents all chain active probes.
	root := filepath.Join("..", "..")
	passive, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: filepath.Join(root, "examples", "php-cross-chain"), RequireWorkflows: true, MaxPages: 1})
	if err != nil {
		t.Fatal(err)
	}
	if passive.Stats.ActiveRequests != 0 || passive.Stats.WorkflowsSkipped != 1 {
		t.Fatalf("passive chain was not blocked: %+v", passive.Stats)
	}
}

// A real PHP deployment can lack pdo_sqlite. Its 503 prerequisite response
// must never be treated as a tested secure SQL control (or verified chain).
func TestP368ChainMissingPHPDatabaseDriverIsInconclusive(t *testing.T) {
	const token = "8be31ad5407c2f906e11ba89"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chain/read-vulnerable.php":
			if r.URL.Query().Get("page") == "../../chain-private/chain-key.txt" {
				_, _ = w.Write([]byte("VULNORA_CHAIN_KEY:" + token))
			} else {
				_, _ = w.Write([]byte("VULNORA_CHAIN_DEFAULT"))
			}
		case "/chain/sql-vulnerable.php":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("LAB_REQUIREMENT_MISSING: pdo_sqlite"))
		default:
			_, _ = w.Write([]byte("VULNORA_LAB_HOME"))
		}
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", RulesDir: t.TempDir(),
		WorkflowsDir:     filepath.Join("..", "..", "examples", "php-cross-chain"),
		RequireWorkflows: true, Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 15, MaxActiveRequests: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ChainAssessments) != 1 {
		t.Fatalf("missing chain result: %+v; errors=%+v", report.ChainAssessments, report.Errors)
	}
	proof := report.ChainAssessments[0]
	if proof.Status != "inconclusive" || proof.StageOne != "verified" || proof.StageTwo != "not_assessed" || proof.Evidence != "sql_fixture_runtime_prerequisite_missing" {
		t.Fatalf("PHP runtime omission incorrectly classified: %+v", proof)
	}
	if report.Stats.ActiveRequests != 5 || len(report.Errors) != 0 || len(report.Findings) != 0 {
		t.Fatalf("unexpected chain activity: %+v errors=%+v findings=%+v", report.Stats, report.Errors, report.Findings)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "LAB_REQUIREMENT_MISSING: pdo_sqlite") {
		t.Fatal("sensitive/intermediate response text exported")
	}
}
