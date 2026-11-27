// r2cgioption measures one harmless, fixed CGI option parsing boundary on a
// self-owned loopback fixture. It does not send exploit payloads or infer CVEs.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Observation struct {
	ID             string `json:"id"`
	HTTPStatus     int    `json:"http_status"`
	ContentType    string `json:"content_type"`
	Bytes          int    `json:"response_bytes"`
	SHA256         string `json:"response_sha256"`
	Classification string `json:"classification"`
}
type Result struct {
	SchemaVersion   int           `json:"schema_version"`
	Requirement     string        `json:"requirement"`
	PHPVersionScope string        `json:"php_version_scope"`
	Decision        string        `json:"decision"`
	Requests        int           `json:"requests"`
	Observations    []Observation `json:"observations"`
	Limitations     []string      `json:"limitations"`
}

func loopbackBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("only http://127.0.0.1:<port> is permitted")
	}
	if _, err = net.LookupPort("tcp", u.Port()); err != nil {
		return "", err
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}
func execute(ctx context.Context, base string) (Result, error) {
	r := Result{SchemaVersion: 1, Requirement: "R2", PHPVersionScope: "actual_fixture_runtime_only", Decision: "review_required", Limitations: []string{
		"This is a safe, fixed-option CGI parsing diagnostic on a loopback PHP-CGI fixture, not arbitrary CGI exploitation.",
		"The -v option is informational; observing it does not establish command execution, a CVE, or impact.",
		"Linux CGI behavior does not establish Windows codepage CGI argument-injection applicability.",
		"No FPM or multipart checks are repeated. R2 formal approval remains pending.",
	}}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 4 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cases := []struct{ id, uri string }{{"named_parameter_control", base + "/argument_probe.php?label=R2SAFE"}, {"fixed_option_query", base + "/argument_probe.php?-v"}}
	for _, c := range cases {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.uri, nil)
		if err != nil {
			return r, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return r, fmt.Errorf("%s failed: %w", c.id, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
		resp.Body.Close()
		if readErr != nil {
			return r, readErr
		}
		if len(body) > 4096 {
			return r, errors.New("fixture response exceeds 4096-byte limit")
		}
		digest := sha256.Sum256(body)
		o := Observation{ID: c.id, HTTPStatus: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Bytes: len(body), SHA256: hex.EncodeToString(digest[:]), Classification: "inconclusive"}
		if c.id == "named_parameter_control" {
			var parsed struct {
				FixtureID     string `json:"fixture_id"`
				SAPI          string `json:"sapi"`
				LabelAccepted bool   `json:"label_accepted"`
				Label         string `json:"label"`
			}
			if resp.StatusCode == 200 && json.Unmarshal(body, &parsed) == nil && parsed.FixtureID == "vulnora-r2-cgi-v09946" && parsed.SAPI == "cgi-fcgi" && parsed.LabelAccepted && parsed.Label == "R2SAFE" {
				o.Classification = "cgi_fixture_control_verified"
			} else {
				o.Classification = "invalid_fixture_control"
			}
		} else {
			trimmed := strings.TrimSpace(string(body))
			if strings.HasPrefix(trimmed, "PHP ") && (strings.Contains(trimmed, "(cgi-fcgi)") || strings.Contains(trimmed, "(cgi)")) {
				o.Classification = "informational_cgi_option_output_observed"
			} else if strings.Contains(trimmed, `"fixture_id":"vulnora-r2-cgi-v09946"`) || strings.Contains(trimmed, `"fixture_id": "vulnora-r2-cgi-v09946"`) {
				o.Classification = "application_response_observed"
			} else if resp.StatusCode >= 400 {
				o.Classification = "request_rejected_or_error"
			}
		}
		r.Requests++
		r.Observations = append(r.Observations, o)
	}
	if r.Observations[0].Classification != "cgi_fixture_control_verified" {
		return r, errors.New("CGI fixture identity or named-parameter control not established")
	}
	return r, nil
}
func run(base, output string) error {
	b, err := loopbackBase(base)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, runErr := execute(ctx, b)
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(output, append(encoded, '\n'), 0600); err != nil {
		return err
	}
	if runErr != nil {
		return runErr
	}
	fmt.Printf("R2 PHP-CGI harmless option control: %s; %d/2 requests recorded; R2 approval unchanged\n", result.Observations[1].Classification, result.Requests)
	return nil
}
func main() {
	base := flag.String("base", "http://127.0.0.1:18101", "exact approved loopback fixture URL")
	output := flag.String("output", "r2-cgi-option-control.json", "output JSON")
	flag.Parse()
	if err := run(*base, *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
