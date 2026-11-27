package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestPHPLooseComparisonControlledProof(t *testing.T) {
	mk := func(url string, status int, body string) contract.Response {
		return contract.Response{URL: url, Method: "GET", Status: status, Body: body, Headers: http.Header{}}
	}
	root := "http://127.0.0.1:8080/type-juggle-vulnerable.php?token="
	values := map[string]any{"probe": mk(root+"0e987654321098", 200, "VULNORA_ACCESS_GRANTED_LAB_ONLY"), "denied": mk(root+"VULNORA_INVALID_CONTROL", 403, "VULNORA_ACCESS_DENIED"), "reference": mk(root+"0e123456789012", 200, "VULNORA_ACCESS_GRANTED_LAB_ONLY")}
	step := contract.Step{Input: "probe", Baseline: "denied", ReferenceProof: "reference", Parameter: "token", Value: "VULNORA_ACCESS_GRANTED_LAB_ONLY", DenyMarker: "VULNORA_ACCESS_DENIED"}
	verify := func(want bool) {
		t.Helper()
		res, err := PHPLooseComparison(step, values, nil, context.Background())
		if err != nil || res != want {
			t.Fatalf("wanted %t, got %v err %v", want, res, err)
		}
	}
	verify(true)
	values["probe"] = mk(root+"0e987654321098", 403, "VULNORA_ACCESS_DENIED")
	verify(false)
	values["probe"] = mk(root+"0e987654321098", 200, "VULNORA_ACCESS_GRANTED_LAB_ONLY")
	values["reference"] = mk(root+"0e987654321098", 200, "VULNORA_ACCESS_GRANTED_LAB_ONLY")
	if _, err := PHPLooseComparison(step, values, nil, context.Background()); err == nil {
		t.Fatal("identical probe and reference must be rejected")
	}
}
