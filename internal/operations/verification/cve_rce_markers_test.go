package verification

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/thackme/vulnora/internal/operations/contract"
)

var cveTestMarker = regexp.MustCompile(`VULNORA_RCE_[0-9a-f]{32}`)

func TestCVEMarkerProofsRequireIndependentPHPOutput(t *testing.T) {
	cases := []struct {
		name, target string
		probe        contract.Operation
		cgi          bool
	}{
		{"PHPUnit", "http://example.test/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", CVE20179841Marker, false},
		{"PHP-CGI", "http://example.test/index.php", CVE20244577Marker, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests []contract.Request
			seenMarkers := []string{}
			ctx := contract.WithCVEMarkerSettings(context.Background(), contract.CVEMarkerSettings{URL: tc.target, Approved: true})
			ctx = contract.WithRequestFetch(ctx, func(_ context.Context, req contract.Request) (contract.Response, error) {
				requests = append(requests, req)
				out := contract.Response{URL: req.URL, Method: req.Method, Status: 200}
				if req.Method == "GET" {
					return out, nil
				}
				marker := cveTestMarker.FindString(req.Body)
				if marker == "" {
					t.Fatalf("POST did not contain bounded nonce marker")
				}
				actualProbe := strings.HasPrefix(req.Body, "<?php")
				if tc.cgi {
					actualProbe = strings.Contains(req.URL, "%ADd+")
				}
				if actualProbe {
					if !strings.HasPrefix(req.Body, "<?php echo '") || !strings.HasSuffix(req.Body, "'; ?>") {
						t.Fatalf("unexpected PHP statement in fixed marker probe")
					}
					seenMarkers = append(seenMarkers, marker)
					out.Body = marker
				}
				if req.AuthContext != "anonymous" {
					t.Fatalf("CVE probe must not inherit credentials")
				}
				return out, nil
			})
			var diagnostic contract.ValidationDiagnostic
			ctx = contract.WithValidationSink(ctx, func(d contract.ValidationDiagnostic) { diagnostic = d })
			result, err := tc.probe(contract.Step{}, nil, nil, ctx)
			if err != nil || result != true || diagnostic.Outcome != "confirmed" {
				t.Fatalf("proof failed: result=%v err=%v diag=%+v", result, err, diagnostic)
			}
			if len(requests) != 4 || len(seenMarkers) != 2 || seenMarkers[0] == seenMarkers[1] {
				t.Fatalf("expected GET, negative control, two distinct positive proofs; requests=%d markers=%v", len(requests), seenMarkers)
			}
		})
	}
}

func TestCVEMarkerFalsePositiveControls(t *testing.T) {
	cases := []struct {
		name, target string
		op           contract.Operation
		echoControl  bool
		expected     string
	}{
		{"no_execution", "https://example.test/index.php", CVE20244577Marker, false, "not_observed"},
		{"reflected_control", "https://example.test/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", CVE20179841Marker, true, "inconclusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			ctx := contract.WithCVEMarkerSettings(context.Background(), contract.CVEMarkerSettings{URL: tc.target, Approved: true})
			ctx = contract.WithRequestFetch(ctx, func(_ context.Context, req contract.Request) (contract.Response, error) {
				requests++
				response := contract.Response{Status: 200, URL: req.URL, Method: req.Method}
				if requests == 2 && tc.echoControl {
					response.Body = cveTestMarker.FindString(req.Body)
				}
				return response, nil
			})
			var outcome string
			ctx = contract.WithValidationSink(ctx, func(d contract.ValidationDiagnostic) { outcome = d.Outcome })
			value, err := tc.op(contract.Step{}, nil, nil, ctx)
			if err != nil || value != false || outcome != tc.expected {
				t.Fatalf("wrong classification: value=%v err=%v outcome=%q", value, err, outcome)
			}
			if tc.echoControl && requests != 2 {
				t.Fatalf("negative-control reflection should stop before proof, got %d requests", requests)
			}
		})
	}
}

func TestCVEMarkerRequiresApprovedScannerContext(t *testing.T) {
	_, err := CVE20179841Marker(contract.Step{}, nil, nil, context.Background())
	if err == nil {
		t.Fatal("unapproved standalone marker proof was accepted")
	}
}
