package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR7TraversalLabRequiresExactApprovedOrigin(t *testing.T) {
	valid := "http://127.0.0.1:18141/"
	if err := validateR7TraversalLabMode(valid, "path", "r7.json", true, true, 50, 20); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"http://localhost:18141/", "http://127.0.0.1:18142/", "https://127.0.0.1:18141/",
		"http://127.0.0.1:18141/traversal-vulnerable.php", "http://127.0.0.1:18141/?file=../canary.txt",
		"http://192.168.1.10:18141/", "http://admin@127.0.0.1:18141/",
	} {
		if err := validateR7TraversalLabMode(target, "path", "r7.json", true, true, 50, 20); err == nil {
			t.Errorf("accepted unapproved target %q", target)
		}
	}
	for _, tc := range []struct {
		scope, out         string
		active, authorized bool
		total, activeMax   int
	}{
		{"host", "r7.json", true, true, 50, 20},
		{"path", "r7.json", false, true, 50, 20},
		{"path", "r7.json", true, false, 50, 20},
		{"path", "", true, true, 50, 20},
		{"path", "r7.json", true, true, 14, 20},
		{"path", "r7.json", true, true, 50, 14},
	} {
		if err := validateR7TraversalLabMode(valid, tc.scope, tc.out, tc.active, tc.authorized, tc.total, tc.activeMax); err == nil {
			t.Errorf("accepted missing scope/approval/budget: %+v", tc)
		}
	}
}

func r7FixtureTestServer(t *testing.T, breakSecure, breakHash, breakMissing bool) *httptest.Server {
	t.Helper()
	contract, err := r7FixtureSourceContract(filepath.Join("..", "..", "lab"))
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "METHOD_DENIED", 405)
			return
		}
		if r.URL.Path == "/r7-source-attestation.php" {
			w.Header().Set("Content-Type", "application/json")
			contract.Fixture = "vulnora-r7-outside-root-v1"
			contract.SAPI = "cli-server"
			contract.DocumentRootVerified = true
			if breakHash {
				contract.SecureSHA256 = strings.Repeat("0", 64)
			}
			_ = json.NewEncoder(w).Encode(contract)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		v := r.URL.Query().Get("file")
		switch r.URL.Path {
		case "/traversal-vulnerable.php":
			switch v {
			case "readme.txt":
				fmt.Fprint(w, r7Readme)
			case "canary.txt":
				fmt.Fprint(w, r7InsideMarker)
			case "../canary.txt":
				fmt.Fprint(w, r7OutsideMarker)
			case "../r7-missing-control.txt":
				if breakMissing {
					fmt.Fprint(w, r7OutsideMarker)
				} else {
					http.Error(w, "File not found", 404)
				}
			default:
				http.Error(w, "File not found", 404)
			}
		case "/traversal-secure.php":
			switch v {
			case "readme.txt":
				fmt.Fprint(w, r7Readme)
			case "canary.txt":
				fmt.Fprint(w, r7InsideMarker)
			case "../canary.txt":
				if breakSecure {
					fmt.Fprint(w, r7OutsideMarker)
				} else {
					http.Error(w, "Invalid file identifier", 400)
				}
			default:
				http.Error(w, "Invalid file identifier", 400)
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestR7TraversalLabAttestedRepeatedControls(t *testing.T) {
	server := r7FixtureTestServer(t, false, false, false)
	defer server.Close()
	ev, err := runR7TraversalLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "lab"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Status != "confirmed_bounded_directory_escape" || !ev.SourceAttested ||
		!ev.InsideRootDistinct || !ev.OutsideRootReadVerified || !ev.SecureControlBlocked ||
		!ev.MissingControlBlocked || ev.Requests != 15 || ev.RepeatCount != 2 ||
		ev.Exploitability != "bounded_effect_verified" {
		t.Fatalf("R7 bounded evidence incomplete: %+v", ev)
	}
}

func TestR7TraversalLabFailsClosedOnSpoofedSourceAndControls(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		secure, hash, missing bool
	}{
		{"secure_allows_parent", true, false, false},
		{"source_hash_mismatch", false, true, false},
		{"missing_file_returns_marker", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := r7FixtureTestServer(t, tc.secure, tc.hash, tc.missing)
			defer server.Close()
			ev, err := runR7TraversalLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "lab"), time.Second)
			if err == nil || ev.Status != "inconclusive" || ev.Exploitability != "not_established" || ev.OutsideRootReadVerified {
				t.Fatalf("R7 incorrectly confirmed failed controls: %+v, err=%v", ev, err)
			}
			if ev.Requests > r7LabRequestBudget {
				t.Fatalf("R7 exceeded request budget: %+v", ev)
			}
		})
	}
}

func TestR7TraversalLabRejectsUnapprovedLocalFixture(t *testing.T) {
	_, err := r7FixtureSourceContract(t.TempDir())
	if err == nil {
		t.Fatal("R7 accepted nonexistent fixture")
	}
}
