package r6sqlite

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
	"strconv"
	"strings"
	"time"

"github.com/thackme/vulnora/internal/labcontract"
)

const RequestBudget = 15

type Evidence struct {
	Status              string `json:"status"`
	Reason              string `json:"reason"`
	Requests            int    `json:"requests"`
	SourceAttested      bool   `json:"source_attested"`
	RepeatCount         int    `json:"repeat_count"`
	VulnerableBehavior  string `json:"vulnerable_behavior"`
	SecureBehavior      string `json:"secure_behavior"`
	InvalidInputBlocked bool   `json:"invalid_input_blocked"`
	VulnerableSHA256    string `json:"vulnerable_sha256,omitempty"`
	SecureSHA256        string `json:"secure_sha256,omitempty"`
	Scope              string `json:"scope"`
	Exploitability      string `json:"exploitability"`
}


// Native R6 verification is an opt-in owned-loopback laboratory check.
// Never promote a generic SQL response differential into a confirmed finding.
func Validate(target, scope, output string, active, authorized bool, maxRequests, maxActive int) error {
	u, err := url.Parse(target)
	if err != nil || u == nil {
		return errors.New("-r6-sql-lab requires a valid loopback HTTP target")
	}
	port, portErr := strconv.Atoi(u.Port())
	if portErr != nil || port < 1 || port > 65535 ||
		u.Scheme != "http" || u.Hostname() != "127.0.0.1" ||
		u.EscapedPath() != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		scope != "path" || !active || !authorized || output == "" {
		return errors.New("-r6-sql-lab requires http://127.0.0.1:<port>/ with -scope path -active -authorize-lab and -output")
	}
	if maxRequests < RequestBudget || maxActive < RequestBudget {
		return fmt.Errorf("-r6-sql-lab needs at least %d available HTTP and active requests with finite limits", RequestBudget)
	}
	return nil
}

type r6Attestation struct {
	Fixture          string `json:"fixture"`
	PDOSQLite        bool   `json:"pdo_sqlite"`
	VulnerableSHA256 string `json:"vulnerable_sha256"`
	SecureSHA256     string `json:"secure_sha256"`
}

// Verify the bundled read-only in-memory SQLite query source and its secure
// prepared-statement control. The running PHP service independently exposes
// their hashes from its own document root; mismatches fail closed.
func SourceContract(labDir string) (string, string, error) {
	read := func(file, embedded string) ([]byte, error) {
		if labDir == "" { return labcontract.Read(embedded) }
		return os.ReadFile(filepath.Join(labDir, file))
	}
	vulnerable, err := read("sql-vulnerable.php", "r6-vulnerable.txt")
	if err != nil {
		return "", "", fmt.Errorf("R6 vulnerable source unavailable: %w", err)
	}
	secure, err := read("sql-secure.php", "r6-secure.txt")
	if err != nil {
		return "", "", fmt.Errorf("R6 secure source unavailable: %w", err)
	}
	v, s := string(vulnerable), string(secure)
	shared := []string{
		"new PDO('sqlite::memory:')",
		"VULNORA_SQL_ROW_LAB",
		"VULNORA_SQL_NO_ROW",
		"PDO::getAvailableDrivers()",
		"'1 AND 1=1', '1 AND 1=2'",
		"$item = $_GET['item'] ?? '';",
		"'1', '99999'",
	}
	for _, part := range shared {
		if !strings.Contains(v, part) || !strings.Contains(s, part) {
			return "", "", errors.New("R6 PHP sources do not match the bounded SQLite lab contract")
		}
	}
	if !strings.Contains(v, "$pdo->query(\"SELECT label FROM vulnora_items WHERE id = \" . $item)") ||
		!strings.Contains(s, "$pdo->prepare(\"SELECT label FROM vulnora_items WHERE id = ?\")") ||
		!strings.Contains(s, "$stmt->execute([$item]);") {
		return "", "", errors.New("R6 source missing query-concatenation or prepared-statement reference proof")
	}
	vhash, shash := sha256.Sum256(vulnerable), sha256.Sum256(secure)
	return hex.EncodeToString(vhash[:]), hex.EncodeToString(shash[:]), nil
}

func Run(ctx context.Context, baseURL, labDir string, timeout time.Duration) (Evidence, error) {
	ev := Evidence{
		Status: "inconclusive",
		Reason: "R6 attested source and repeated fixed controls are incomplete",
		RepeatCount: 2,
		Scope: "owned_loopback_sqlite_fixture",
		Exploitability: "not_established",
		VulnerableBehavior: "not_verified",
		SecureBehavior: "not_verified",
	}
	vhash, shash, err := SourceContract(labDir)
	if err != nil {
		ev.Reason = err.Error()
		return ev, err
	}
	ev.VulnerableSHA256, ev.SecureSHA256 = vhash, shash
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10*time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()

	// Fixed GET-only paths and parameters; no arbitrary SQL is submitted.
	fetch := func(path, value string, hasInput bool) (int, string, string, error) {
		u, err := url.Parse(baseURL)
		if err != nil || u == nil {
			return 0, "", "", errors.New("invalid exact loopback URL")
		}
		u.Path = path
		if hasInput {
			u.RawQuery = url.Values{"item": []string{value}}.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, "", "", err
		}
		ev.Requests++ // attempted dispatch is counted, including failures
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", "", fmt.Errorf("R6 fixed read-only GET failed: %w", err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 2049))
		if err != nil || len(data) > 2048 {
			return 0, "", "", errors.New("R6 response failed bounded body read")
		}
		return resp.StatusCode, strings.TrimSpace(string(data)), resp.Header.Get("Content-Type"), nil
	}

	code, body, contentType, err := fetch("/r6-source-attestation.php", "", false)
	if err != nil || code != http.StatusOK || !strings.HasPrefix(contentType, "application/json") {
		e := errors.New("R6 server source attestation unavailable or pdo_sqlite missing")
		ev.Reason = e.Error()
		return ev, e
	}
	var attested r6Attestation
	if err := json.Unmarshal([]byte(body), &attested); err != nil ||
		attested.Fixture != "vulnora-r6-sqlite-bounded-v1" || !attested.PDOSQLite ||
		!strings.EqualFold(attested.VulnerableSHA256, vhash) ||
		!strings.EqualFold(attested.SecureSHA256, shash) {
		// Show only digest prefixes (not source contents or response bodies).
		// The most common cause is a running PHP server serving an older
		// source checkout while Vulnora reads its newer packaged lab files.
		shortHash := func(v string) string {
			if len(v) > 12 { return v[:12] }
			if v == "" { return "missing" }
			return v
		}
		e := fmt.Errorf(
			"R6 PHP server source hashes or fixture identity mismatch (fixture=%q pdo_sqlite=%t vulnerable local/server=%s/%s secure local/server=%s/%s); confirm the PHP server and Vulnora use identical owned lab sources",
			attested.Fixture, attested.PDOSQLite,
			shortHash(vhash), shortHash(attested.VulnerableSHA256),
			shortHash(shash), shortHash(attested.SecureSHA256))
		ev.Reason = e.Error()
		return ev, e
	}
	ev.SourceAttested = true
	type step struct { file, input, expected string }
	const row = "VULNORA_SQL_ROW_LAB"
	const none = "VULNORA_SQL_NO_ROW"
	controls := []step{
		{"/sql-vulnerable.php", "1", row},
		{"/sql-vulnerable.php", "1 AND 1=1", row},
		{"/sql-vulnerable.php", "1 AND 1=2", none},
		{"/sql-secure.php", "1", row},
		{"/sql-secure.php", "1 AND 1=1", none},
		{"/sql-secure.php", "1 AND 1=2", none},
	}
	for repetition := 0; repetition < ev.RepeatCount; repetition++ {
		for _, control := range controls {
			status, value, ct, reqErr := fetch(control.file, control.input, true)
			if reqErr != nil || status != http.StatusOK ||
				!strings.HasPrefix(ct, "text/plain") || value != control.expected {
				e := errors.New("R6 repeated baseline/true/false or secure controls failed")
				ev.Reason = e.Error()
				return ev, e
			}
		}
	}
	ev.VulnerableBehavior = "baseline_and_true_row_false_no_row_repeated"
	ev.SecureBehavior = "baseline_row_true_and_false_no_row_repeated"
	for _, file := range []string{"/sql-vulnerable.php", "/sql-secure.php"} {
		status, value, ct, reqErr := fetch(file, "1 OR 1=1", true)
		if reqErr != nil || status != http.StatusUnprocessableEntity ||
			!strings.HasPrefix(ct, "text/plain") || value != "INVALID_LAB_INPUT" {
			e := errors.New("R6 disallowed SQL input rejection controls failed")
			ev.Reason = e.Error()
			return ev, e
		}
	}
	ev.InvalidInputBlocked = true
	if ev.Requests != RequestBudget {
		e := errors.New("R6 requests differ from fixed 15-request contract")
		ev.Reason = e.Error()
		return ev, e
	}
	ev.Status = "confirmed_bounded_sql_query_effect"
	ev.Exploitability = "bounded_effect_verified"
	ev.Reason = "server-reported PHP source hashes matched local SQLite files; repeated SQL query controls, prepared-statement negatives and invalid-input rejections passed"
	return ev, nil
}
