package workflow

import (
	"context"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestV019AssuranceAndProvenance(t *testing.T) {
	defs, err := Load("../../examples/verified-authorization", DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	reg := DefaultRegistry()
	reg["http.request"] = func(s Step, _ map[string]any, _ Fetch, _ context.Context) (any, error) {
		body, status := "ACCESS_DENIED", 401
		if strings.Contains(s.Path, "identity-proof.php") {
			switch s.AuthContext {
			case "viewer":
				body, status = "identity_marker:viewer:LAB_ONLY", 200
			case "analyst":
				body, status = "identity_marker:analyst:LAB_ONLY", 200
			}
		} else if s.AuthContext == "analyst" || strings.Contains(s.Path, "insecure") {
			body, status = "protected_record:LAB_2026_SAFE", 200
		} else {
			status = 403
		}
		return contract.Response{URL: "http://lab/" + strings.TrimPrefix(s.Path, "./"), Method: "GET", Status: status, AuthContext: s.AuthContext, Body: body}, nil
	}
	for _, d := range defs {
		f, err := Execute(context.Background(), d, reg, func(context.Context, string) (Response, error) { return Response{}, nil })
		if err != nil {
			t.Fatal(err)
		}
		if d.ID != "verified-policy-lab" {
			if f != nil {
				t.Fatal("secure endpoint unexpectedly matched")
			}
			continue
		}
		if f == nil || f.Status != "confirmed" || f.Verification == nil {
			t.Fatalf("missing scoped finding: %+v", f)
		}
		a := f.Verification
		if a.Scope != "configured_policy" || a.IdentityAssurance != "application_marker_only" || a.ProductionIdentityVerified || a.PolicyOutcome != "violation_candidate" || len(a.ProofSteps) != 3 || len(a.IdentityEndpoints) != 2 {
			t.Fatalf("incorrect assurance: %+v", a)
		}
		count := 0
		for _, e := range f.EvidenceRecords {
			if e.Operation == "verify.identity_marker" {
				count++
				if !e.IdentityVerified || e.IdentityAssurance != "application_marker_only" {
					t.Fatalf("missing scoped proof: %+v", e)
				}
			}
		}
		if count != 2 {
			t.Fatalf("expected 2 identity proof records, got %d", count)
		}
	}
}
func TestV019RejectMarkerCapabilityGrant(t *testing.T) {
	defs, err := Load("../../examples/verified-authorization", DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	defs[0].Provides = "authorization_bypass"
	if err := defs[0].Validate(DefaultRegistry()); err == nil {
		t.Fatal("marker-based policy workflow granted capability")
	}
}
