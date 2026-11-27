package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

func identityHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// IdentityMarker proves only the configured application's marker is exclusive to
// the selected named context compared to an anonymous request to the same endpoint.
func IdentityMarker(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	named, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a named-context response", s.Input)
	}
	anon, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not an anonymous response", s.Baseline)
	}
	if s.Value == "" {
		return nil, fmt.Errorf("identity marker required")
	}
	proof := contract.IdentityProof{Assurance: "application_marker_only", Context: named.AuthContext, Endpoint: named.URL, Status: named.Status, AnonymousStatus: anon.Status, ResponseSHA256: identityHash(named.Body), AnonymousSHA256: identityHash(anon.Body)}
	proof.Verified = named.AuthContext != "" && named.AuthContext != "anonymous" && anon.AuthContext == "anonymous" && named.URL != "" && named.URL == anon.URL && named.Status >= 200 && named.Status < 300 && anon.Status >= 400 && anon.Status < 500 && strings.Contains(named.Body, s.Value) && !strings.Contains(anon.Body, s.Value)
	return proof, nil
}

// AuthorizationPolicy joins a policy decision with two separate identity proofs.
// It does not accept arbitrary response differences or cookies as proof.
func AuthorizationPolicy(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	decision, ok := values[s.Input].(contract.PolicyDecision)
	if !ok {
		return nil, fmt.Errorf("%s is not a policy decision", s.Input)
	}
	tested, ok := values[s.TestedProof].(contract.IdentityProof)
	if !ok {
		return nil, fmt.Errorf("%s is not an identity proof", s.TestedProof)
	}
	reference, ok := values[s.ReferenceProof].(contract.IdentityProof)
	if !ok {
		return nil, fmt.Errorf("%s is not a reference identity proof", s.ReferenceProof)
	}
	if !tested.Verified || !reference.Verified || tested.Context == reference.Context {
		return false, nil
	}
	return decision.Outcome == "violation_candidate" && decision.ExpectedAccess == "deny" && decision.LowerContext == tested.Context && decision.AuthorizedContext == reference.Context && decision.ResourceURL != "" && decision.LowerStatus >= 200 && decision.LowerStatus < 300 && decision.AuthorizedStatus >= 200 && decision.AuthorizedStatus < 300, nil
}
