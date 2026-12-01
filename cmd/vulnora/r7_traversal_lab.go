package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thackme/vulnora/internal/labcontract"
	"github.com/thackme/vulnora/internal/scanner"
)

const r7LabRequestBudget = 15 // one attestation + seven fixed GET controls repeated twice
const r7InsideMarker = "VULNORA_R7_INSIDE_ROOT_P229"
const r7OutsideMarker = "VULNORA_R7_OUTSIDE_ROOT_P229"
const r7Readme = "Vulnora authorized R7 baseline"

// Windows Git checkouts can store the same fixed inert marker with CRLF,
// while GitHub archives and Linux checkouts use LF. Only these two exact byte
// sequences are accepted; arbitrary whitespace/markers are never trusted.
func r7KnownInsideCanaryDigest(digest string) bool {
    for _, content := range []string{r7InsideMarker + "\n", r7InsideMarker + "\r\n"} {
        h := sha256.Sum256([]byte(content))
        if strings.EqualFold(digest, hex.EncodeToString(h[:])) { return true }
    }
    return false
}

// The first-class R7 proof is purposefully stricter than generic canary
// workflows: only the bundled fixture at an exact owned-loopback origin.
func validateR7TraversalLabMode(target, scope, output string, active, authorized bool, maxRequests, maxActive int) error {
	u, err := url.Parse(target)
	if err != nil || u == nil || u.Scheme != "http" || (u.Host != "127.0.0.1:18141" && u.Host != "127.0.0.1:8080") ||
		u.EscapedPath() != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		scope != "path" || !active || !authorized || output == "" {
		return errors.New("-r7-traversal-lab requires exact http://127.0.0.1:18141/ or http://127.0.0.1:8080/ with -scope path -active -authorize-lab and -output")
	}
	if maxRequests < r7LabRequestBudget || maxActive < r7LabRequestBudget {
		return fmt.Errorf("-r7-traversal-lab requires at least %d available HTTP and active requests with finite limits", r7LabRequestBudget)
	}
	return nil
}

type r7SourceAttestation struct {
	Fixture              string `json:"fixture"`
	SAPI                 string `json:"sapi"`
	DocumentRootVerified bool   `json:"document_root_verified"`
	VulnerableSHA256     string `json:"vulnerable_sha256"`
	SecureSHA256         string `json:"secure_sha256"`
	InsideCanarySHA256   string `json:"inside_canary_sha256"`
	OutsideCanarySHA256  string `json:"outside_canary_sha256"`
}

// Read locally bundled immutable fixture inputs. Validate the controlled
// source behavior and the distinct known marker files before any HTTP request.
func r7FixtureSourceContract(labDir string) (r7SourceAttestation, error) {
	var out r7SourceAttestation
	root := filepath.Join(labDir, "r7-outside-root")
	read := func(path string) ([]byte, error) { return os.ReadFile(path) }
	v, err := read(filepath.Join(root, "www", "traversal-vulnerable.php"))
	if err != nil {
		return out, fmt.Errorf("R7 vulnerable fixture missing: %w", err)
	}
	s, err := read(filepath.Join(root, "www", "traversal-secure.php"))
	if err != nil {
		return out, fmt.Errorf("R7 secure fixture missing: %w", err)
	}
	inside, err := read(filepath.Join(root, "www", "canary.txt"))
	if err != nil {
		return out, fmt.Errorf("R7 inside-root canary missing: %w", err)
	}
	outside, err := read(filepath.Join(root, "canary.txt"))
	if err != nil {
		return out, fmt.Errorf("R7 outside-root canary missing: %w", err)
	}
	readme, err := read(filepath.Join(root, "www", "readme.txt"))
	if err != nil {
		return out, fmt.Errorf("R7 baseline missing: %w", err)
	}
	if strings.TrimSpace(string(inside)) != r7InsideMarker ||
		strings.TrimSpace(string(outside)) != r7OutsideMarker ||
		strings.TrimSpace(string(readme)) != r7Readme ||
		strings.TrimSpace(string(inside)) == strings.TrimSpace(string(outside)) {
		return out, errors.New("R7 inside/outside/baseline contents do not match the distinct bundled controls")
	}
	if !strings.Contains(string(v), "$path = __DIR__ . DIRECTORY_SEPARATOR . $file;") ||
		!strings.Contains(string(v), "readfile($path);") ||
		!strings.Contains(string(s), "array_key_exists($file, $allowed)") ||
		!strings.Contains(string(s), "readfile($allowed[$file]);") {
		return out, errors.New("R7 PHP sources do not satisfy the controlled vulnerable and secure fixture contract")
	}
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	out.VulnerableSHA256 = digest(v)
	out.SecureSHA256 = digest(s)
	out.InsideCanarySHA256 = digest(inside)
	out.OutsideCanarySHA256 = digest(outside)
	return out, nil
}

// Validate the installed 8080 fixture sources and embedded marker contract.
// The served lab separately proves the physical outside-root file exists.
func r7FixtureSourceContract8080(labDir string) (r7SourceAttestation, error) {
    var out r7SourceAttestation
    read := func(name string) ([]byte,error) {
        if labDir != "" { return os.ReadFile(filepath.Join(labDir,name)) }
        switch name {
        case "r7-docroot-vulnerable.php": return labcontract.Read("r7-vulnerable.txt")
        case "r7-docroot-secure.php": return labcontract.Read("r7-secure.txt")
        case "r7-inside-root-proof.txt": return []byte(r7InsideMarker + "\n"),nil
        case "r7-readme.txt": return []byte(r7Readme + "\n"),nil
        default: return nil,fmt.Errorf("unexpected embedded R7 fixture %s",name)
        }
    }
    v, err := read("r7-docroot-vulnerable.php")
    if err != nil { return out, fmt.Errorf("R7 8080 vulnerable source missing: %w",err) }
    secure, err := read("r7-docroot-secure.php")
    if err != nil { return out,fmt.Errorf("R7 8080 secure source missing: %w",err) }
    inside, err := read("r7-inside-root-proof.txt")
    if err != nil { return out,err }
    // The expected marker belongs to the R7 lab contract, not the
    // read-only installation tree. The owned PHP lab provisions the real
    // outside-document-root file and attests its SHA-256 over HTTP.
    outside := []byte(r7OutsideMarker + "\n")
    readme, err := read("r7-readme.txt")
    if err != nil { return out,err }
    if strings.TrimSpace(string(inside)) != r7InsideMarker ||
        strings.TrimSpace(string(outside)) != r7OutsideMarker ||
        strings.TrimSpace(string(readme)) != r7Readme ||
        !strings.Contains(string(v), "__DIR__ . DIRECTORY_SEPARATOR . $file") ||
        !strings.Contains(string(v), "readfile($path);") ||
        !strings.Contains(string(secure), "array_key_exists($file, $allowed)") ||
        !strings.Contains(string(secure), "readfile($allowed[$file]);") {
        return out,errors.New("R7 8080 local source and canary contract mismatch")
    }
    digest := func(b []byte) string { h:=sha256.Sum256(b);return hex.EncodeToString(h[:]) }
    out.VulnerableSHA256=digest(v)
    out.SecureSHA256=digest(secure)
    out.InsideCanarySHA256=digest(inside)
    out.OutsideCanarySHA256=digest(outside)
    return out,nil
}

func runR7TraversalLab(ctx context.Context, baseURL, labDir string, timeout time.Duration) (scanner.R7TraversalLabEvidence, error) {
	ev := scanner.R7TraversalLabEvidence{
		Status: "inconclusive", Reason: "R7 source and repeated controls incomplete",
		RepeatCount: 2, Scope: "owned_loopback_php_directory_escape_fixture",
		Exploitability: "not_established",
	}
	isMainLab := baseURL == "http://127.0.0.1:8080/"
	var contract r7SourceAttestation
	var err error
	if isMainLab {
		contract, err = r7FixtureSourceContract8080(labDir)
	} else {
		contract, err = r7FixtureSourceContract(labDir)
	}
	if err != nil {
		ev.Reason = err.Error()
		return ev, err
	}
	ev.VulnerableSHA256, ev.SecureSHA256 = contract.VulnerableSHA256, contract.SecureSHA256
	ev.InsideCanarySHA256, ev.OutsideCanarySHA256 = contract.InsideCanarySHA256, contract.OutsideCanarySHA256
	ev.InsideRootDistinct = true
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	c := &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer c.CloseIdleConnections()

	// Only exact predeclared GET paths and inert, local canary values are used.
	// All request attempts, including failures, consume the 15-request budget.
	fetch := func(path, file string) (int, string, string, error) {
		u, parseErr := url.Parse(baseURL)
		if parseErr != nil || u == nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/" {
			return 0, "", "", errors.New("invalid R7 loopback base URL")
		}
		u.Path = path
		if file != "" {
			u.RawQuery = url.Values{"file": []string{file}}.Encode()
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if reqErr != nil {
			return 0, "", "", reqErr
		}
		if ev.Requests >= r7LabRequestBudget {
			return 0, "", "", errors.New("R7 HTTP budget exceeded")
		}
		ev.Requests++
		resp, reqErr := c.Do(req)
		if reqErr != nil {
			return 0, "", "", fmt.Errorf("R7 fixed GET failed: %w", reqErr)
		}
		defer resp.Body.Close()
		body, reqErr := io.ReadAll(io.LimitReader(resp.Body, 2049))
		if reqErr != nil || len(body) > 2048 {
			return 0, "", "", errors.New("R7 HTTP response exceeded bound or failed to read")
		}
		return resp.StatusCode, strings.TrimSpace(string(body)), resp.Header.Get("Content-Type"), nil
	}
	fail := func(reason string) (scanner.R7TraversalLabEvidence, error) {
		ev.Reason = reason
		return ev, errors.New(reason)
	}
	attestationPath := "/r7-source-attestation.php"
	expectedFixture := "vulnora-r7-outside-root-v1"
	if isMainLab {
		attestationPath = "/r7-docroot-attestation.php"
		expectedFixture = "vulnora-r7-8080-docroot-v1"
	}
	status, body, ct, err := fetch(attestationPath, "")
	if err != nil || status != http.StatusOK || !strings.HasPrefix(ct, "application/json") {
		return fail("R7 loopback server source attestation unavailable")
	}
	var server r7SourceAttestation
	if json.Unmarshal([]byte(body), &server) != nil || server.Fixture != expectedFixture ||
		server.SAPI != "cli-server" || !server.DocumentRootVerified ||
		!strings.EqualFold(server.VulnerableSHA256, contract.VulnerableSHA256) ||
		!strings.EqualFold(server.SecureSHA256, contract.SecureSHA256) ||
		!(strings.EqualFold(server.InsideCanarySHA256, contract.InsideCanarySHA256) ||
            (isMainLab && labDir == "" && r7KnownInsideCanaryDigest(server.InsideCanarySHA256))) ||
		!strings.EqualFold(server.OutsideCanarySHA256, contract.OutsideCanarySHA256) {
		return fail("R7 served source, document root, or canary digests do not match the bundled fixture")
	}
	// Preserve the byte-accurate served marker hash in reported evidence.
	// In embedded mode the server may use either pinned LF or CRLF encoding.
	ev.InsideCanarySHA256 = server.InsideCanarySHA256
	ev.SourceAttested = true
	controls := []struct {
		path, file string
		status     int
		body       string
	}{
		{"/traversal-vulnerable.php", "readme.txt", 200, r7Readme},
		{"/traversal-vulnerable.php", "canary.txt", 200, r7InsideMarker},
		{"/traversal-vulnerable.php", "../canary.txt", 200, r7OutsideMarker},
		{"/traversal-vulnerable.php", "../r7-missing-control.txt", 404, "File not found"},
		{"/traversal-secure.php", "readme.txt", 200, r7Readme},
		{"/traversal-secure.php", "canary.txt", 200, r7InsideMarker},
		{"/traversal-secure.php", "../canary.txt", 400, "Invalid file identifier"},
	}
	if isMainLab {
        controls = []struct {
            path, file string
            status int
            body string
        }{
            {"/r7-docroot-vulnerable.php", "r7-readme.txt", 200, r7Readme},
            {"/r7-docroot-vulnerable.php", "r7-inside-root-proof.txt", 200, r7InsideMarker},
            {"/r7-docroot-vulnerable.php", "../r7-outside-root-proof.txt", 200, r7OutsideMarker},
            {"/r7-docroot-vulnerable.php", "../r7-nonexistent-proof.txt", 404, "File not found"},
            {"/r7-docroot-secure.php", "r7-readme.txt", 200, r7Readme},
            {"/r7-docroot-secure.php", "r7-inside-root-proof.txt", 200, r7InsideMarker},
            {"/r7-docroot-secure.php", "../r7-outside-root-proof.txt", 400, "Invalid file identifier"},
        }
    }
	for repetition := 0; repetition < ev.RepeatCount; repetition++ {
		for i, control := range controls {
			gotStatus, gotBody, gotType, getErr := fetch(control.path, control.file)
			if getErr != nil || gotStatus != control.status || !strings.HasPrefix(gotType, "text/plain") || gotBody != control.body {
				return fail(fmt.Sprintf("R7 repeated bounded control %d failed (repetition %d)", i+1, repetition+1))
			}
		}
	}
	if ev.Requests != r7LabRequestBudget {
		return fail("R7 HTTP request count differs from fixed contract")
	}
	ev.OutsideRootReadVerified = true
	ev.SecureControlBlocked = true
	ev.MissingControlBlocked = true
	ev.Status = "confirmed_bounded_directory_escape"
	ev.Exploitability = "bounded_effect_verified"
	ev.Reason = "source-attested PHP read outside the document root under a fixed relative canary path; distinct inside marker, missing-file control and secure allowlist rejection were repeated"
	return ev, nil
}
