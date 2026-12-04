package main

import (
	"context"
    "crypto/sha256"
    "encoding/hex"
    "os"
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
	if err := validateR7TraversalLabMode("http://127.0.0.1:8080/", "path", "r7.json", true, true, 50, 20); err != nil {
		t.Fatalf("owned 8080 lab should be supported: %v",err)
	}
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
	contract, err := r7FixtureSourceContract(filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"))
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
	ev, err := runR7TraversalLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"), time.Second)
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
			ev, err := runR7TraversalLab(context.Background(), server.URL+"/", filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"), time.Second)
			if err == nil || ev.Status != "inconclusive" || ev.Exploitability != "not_established" || ev.OutsideRootReadVerified {
				t.Fatalf("R7 incorrectly confirmed failed controls: %+v, err=%v", ev, err)
			}
			if ev.Requests > r7LabRequestBudget {
				t.Fatalf("R7 exceeded request budget: %+v", ev)
			}
		})
	}
}

func TestR7MainLabSourceContract(t *testing.T) {
    contract, err := r7FixtureSourceContract8080(filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab"))
    if err != nil { t.Fatal(err) }
    for name, digest := range map[string]string{
        "vulnerable": contract.VulnerableSHA256,
        "secure": contract.SecureSHA256,
        "inside": contract.InsideCanarySHA256,
        "outside": contract.OutsideCanarySHA256,
    } {
        if len(digest) != 64 {
            t.Fatalf("%s: incomplete SHA-256",name)
        }
    }
    if contract.InsideCanarySHA256 == contract.OutsideCanarySHA256 {
        t.Fatal("8080 inside and outside canaries must be different")
    }
    // An explicitly configured but missing trusted lab directory must fail;
    // only an absent configuration uses the embedded immutable source.
    if _, err := r7FixtureSourceContract8080(t.TempDir()); err == nil {
        t.Fatal("8080 source attestation accepted a missing explicitly supplied fixture")
    }
    embedded, err := r7FixtureSourceContract8080("")
    if err != nil { t.Fatalf("installed scanner missing embedded R7 proof: %v",err) }
    if contract.VulnerableSHA256 != embedded.VulnerableSHA256 ||
        contract.SecureSHA256 != embedded.SecureSHA256 ||
        !r7KnownInsideCanaryDigest(contract.InsideCanarySHA256) ||
        !r7KnownInsideCanaryDigest(embedded.InsideCanarySHA256) ||
        contract.OutsideCanarySHA256 != embedded.OutsideCanarySHA256 {
        t.Fatalf("embedded R7 proof differs from tracked lab sources: %#v / %#v",embedded,contract)
    }
}

func TestR7TraversalLabRejectsUnapprovedLocalFixture(t *testing.T) {
	_, err := r7FixtureSourceContract(t.TempDir())
	if err == nil {
		t.Fatal("R7 accepted nonexistent fixture")
	}
}

func TestR7MainLabContractDoesNotRequireOutsideFileInInstallRoot(t *testing.T) {
    source := filepath.Join("..", "..", "internal", "testfixtures", "assessment-lab")
    // Construct an isolated, read-only-style installation containing only
    // the inside fixture files, never a sibling outside-root proof.
    root := t.TempDir()
    lab := filepath.Join(root, "lab")
    if err := os.Mkdir(lab, 0755); err != nil { t.Fatal(err) }
    for _, name := range []string{"r7-docroot-vulnerable.php", "r7-docroot-secure.php", "r7-inside-root-proof.txt", "r7-readme.txt"} {
        data, err := os.ReadFile(filepath.Join(source, name))
        if err != nil { t.Fatal(err) }
        if err := os.WriteFile(filepath.Join(lab, name), data, 0644); err != nil { t.Fatal(err) }
    }
    contract, err := r7FixtureSourceContract8080(lab)
    if err != nil { t.Fatalf("embedded R7 contract must not require outside-root file in install: %v", err) }
    expected := sha256.Sum256([]byte(r7OutsideMarker + "\n"))
    if contract.OutsideCanarySHA256 != hex.EncodeToString(expected[:]) {
        t.Fatalf("outside marker digest mismatch: %s", contract.OutsideCanarySHA256)
    }
    if _, err := os.Stat(filepath.Join(root, "r7-outside-root-proof.txt")); !os.IsNotExist(err) {
        t.Fatalf("source validation must not create an outside-root file: %v", err)
    }
}

func TestR7EmbeddedInsideMarkerAllowsOnlyExactNewlineEncodings(t *testing.T) {
    for _, marker := range []string{r7InsideMarker + "\n", r7InsideMarker + "\r\n"} {
        h := sha256.Sum256([]byte(marker))
        if !r7KnownInsideCanaryDigest(hex.EncodeToString(h[:])) {
            t.Fatalf("rejected trusted marker encoding %q", marker)
        }
    }
    for _, marker := range []string{r7InsideMarker, r7InsideMarker + "\n\n",
        r7InsideMarker + " \n", "WRONG_MARKER\n"} {
        h := sha256.Sum256([]byte(marker))
        if r7KnownInsideCanaryDigest(hex.EncodeToString(h[:])) {
            t.Fatalf("accepted unapproved marker encoding %q", marker)
        }
    }
}
