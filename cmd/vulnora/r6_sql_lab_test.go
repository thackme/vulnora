package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r6FixtureTestServer(t *testing.T, brokenSecure bool, brokenHash bool) *httptest.Server {
	t.Helper()
	lab := filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab")
	vhash, shash, err := r6FixtureSourceContract(lab)
	if err != nil { t.Fatal(err) }
	if brokenHash { shash = strings.Repeat("0", 64) }
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "METHOD_DENIED", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/r6-source-attestation.php":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"fixture": "vulnora-r6-sqlite-bounded-v1",
				"pdo_sqlite": true,
				"vulnerable_sha256": vhash,
				"secure_sha256": shash,
			})
		case "/sql-vulnerable.php", "/sql-secure.php":
			w.Header().Set("Content-Type", "text/plain")
			v := r.URL.Query().Get("item")
			if v == "1 OR 1=1" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				fmt.Fprint(w, "INVALID_LAB_INPUT")
				return
			}
			result := "VULNORA_SQL_NO_ROW"
			if v == "1" || (r.URL.Path == "/sql-vulnerable.php" && v == "1 AND 1=1") ||
				(brokenSecure && r.URL.Path == "/sql-secure.php" && v == "1 AND 1=1") {
				result = "VULNORA_SQL_ROW_LAB"
			}
			fmt.Fprint(w, result)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestR6SQLLabAllowsOnlyExactApprovedLoopback(t *testing.T) {
	valid := "http://127.0.0.1:18138/"
	for _, target := range []string{"http://127.0.0.1:8080/", "http://127.0.0.1:18139/"} {
		if err := validateR6SQLLabMode(target, "path", "r6.json", true, true, 90, 40); err != nil { t.Fatalf("valid loopback port rejected %q: %v", target, err) }
	}
	if err := validateR6SQLLabMode(valid, "path", "demo-results/r6.json", true, true, 90, 40); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"https://127.0.0.1:18138/",
		"http://localhost:18138/",
		"http://127.0.0.1:0/",
		"http://127.0.0.1:65536/",
		"http://127.0.0.1:18138/sql-vulnerable.php",
		"http://127.0.0.1:18138/?item=1",
		"http://192.168.1.9:18138/",
	} {
		if err := validateR6SQLLabMode(target, "path", "out.json", true, true, 90, 40); err == nil {
			t.Fatalf("R6 accepted out-of-scope target %q", target)
		}
	}
	if validateR6SQLLabMode(valid, "path", "out.json", false, true, 90, 40) == nil { t.Fatal("missing active approval accepted") }
	if validateR6SQLLabMode(valid, "path", "out.json", true, false, 90, 40) == nil { t.Fatal("missing lab authorization accepted") }
	if validateR6SQLLabMode(valid, "path", "", true, true, 90, 40) == nil { t.Fatal("missing output accepted") }
	if validateR6SQLLabMode(valid, "path", "out.json", true, true, 14, 40) == nil { t.Fatal("insufficient HTTP budget accepted") }
	if validateR6SQLLabMode(valid, "path", "out.json", true, true, 90, 14) == nil { t.Fatal("insufficient active budget accepted") }
}

func TestR6SQLLabAttestedRepeatableSQLiteComparison(t *testing.T) {
	server := r6FixtureTestServer(t, false, false)
	defer server.Close()
	lab := filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab")
	ev, err := runR6SQLLab(context.Background(), server.URL+"/", lab, 2*time.Second)
	if err != nil { t.Fatal(err) }
	if ev.Status != "confirmed_bounded_sql_query_effect" || !ev.SourceAttested || !ev.InvalidInputBlocked || ev.Requests != 15 || ev.RepeatCount != 2 {
		t.Fatalf("incomplete R6 source/HTTP proof: %+v", ev)
	}
	if ev.Exploitability != "bounded_effect_verified" { t.Fatalf("incorrect bounded status: %s", ev.Exploitability) }
	if len(ev.VulnerableSHA256) != 64 || len(ev.SecureSHA256) != 64 { t.Fatal("missing source integrity digests") }
}

func TestR6SQLLabRejectsCounterfeitSecureControl(t *testing.T) {
	server := r6FixtureTestServer(t, true, false)
	defer server.Close()
	ev, err := runR6SQLLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"), time.Second)
	if err == nil || ev.Status != "inconclusive" || ev.Exploitability != "not_established" {
		t.Fatalf("secure control failure incorrectly confirmed: %+v, %v", ev, err)
	}
}

func TestR6SQLLabRejectsUnattestedServerSource(t *testing.T) {
	server := r6FixtureTestServer(t, false, true)
	defer server.Close()
	ev, err := runR6SQLLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"), time.Second)
	if err == nil || ev.Status != "inconclusive" || ev.SourceAttested {
		t.Fatalf("server/source mismatch incorrectly accepted: %+v, %v", ev, err)
	}
	if !strings.Contains(ev.Reason, "secure local/server=") ||
		!strings.Contains(ev.Reason, "vulnerable local/server=") {
		t.Fatalf("R6 mismatch must identify which attested source differs: %s", ev.Reason)
	}
	if strings.Contains(ev.Reason, "SELECT label") {
		t.Fatalf("R6 report must not include PHP source contents: %s", ev.Reason)
	}
}

func TestR6SQLFixtureDigestsAreSHA256(t *testing.T) {
	vhash, shash, err := r6FixtureSourceContract(filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"))
	if err != nil { t.Fatal(err) }
	for _, hash := range []string{vhash, shash} {
		if len(hash) != sha256.Size*2 { t.Fatalf("invalid sha256: %s", hash) }
		if _, err := hex.DecodeString(hash); err != nil { t.Fatal(err) }
	}
}
