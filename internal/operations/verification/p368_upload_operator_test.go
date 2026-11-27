package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestP368UploadRetrievalPositiveNegativeAndGuard(t *testing.T) {
	reg := contract.Registry{}
	Register(reg)
	op := reg["verify.upload_retrieval"]
	step := contract.Step{Input: "after", Baseline: "before", TestedProof: "upload", Value: "VULNORA_CONTROL_12345"}
	values := map[string]any{
		"before": contract.Response{Method: "GET", Status: 404, URL: "http://127.0.0.1/file", Body: "absent"},
		"upload": contract.Response{Method: "POST", Status: 200, Body: "VULNORA_UPLOAD_ACCEPTED"},
		"after":  contract.Response{Method: "GET", Status: 200, URL: "http://127.0.0.1/file", Body: "VULNORA_CONTROL_12345"},
	}
	got, err := op(step, values, nil, context.Background())
	if err != nil || got != true {
		t.Fatalf("positive got=%v err=%v", got, err)
	}
	negative := map[string]any{}
	for k, v := range values {
		negative[k] = v
	}
	negative["after"] = contract.Response{Method: "GET", Status: 200, URL: "http://127.0.0.1/file", Body: "content other than marker"}
	got, err = op(step, negative, nil, context.Background())
	if err != nil || got != false {
		t.Fatalf("negative got=%v err=%v", got, err)
	}
	if _, err = op(step, nil, nil, context.Background()); err == nil {
		t.Fatal("missing evidence accepted")
	}
	step.Value = "arbitrary"
	if _, err = op(step, values, nil, context.Background()); err == nil {
		t.Fatal("non-canary marker accepted")
	}
}
