package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// UploadRetrieval verifies a previously absent benign file is retrievable only
// after an explicitly approved upload returned the lab acceptance marker.
func UploadRetrieval(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	after, ok1 := values[s.Input].(contract.Response)
	before, ok2 := values[s.Baseline].(contract.Response)
	submit, ok3 := values[s.TestedProof].(contract.Response)
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("upload verification requires before, after and POST responses")
	}
	if len(s.Value) < 12 || len(s.Value) > 128 || !strings.HasPrefix(s.Value, "VULNORA_") {
		return nil, errors.New("invalid harmless upload marker")
	}
	return submit.Method == "POST" && submit.Status >= 200 && submit.Status < 300 && strings.Contains(submit.Body, "VULNORA_UPLOAD_ACCEPTED") && after.Method == "GET" && after.Status == 200 && strings.Contains(after.Body, s.Value) && !strings.Contains(before.Body, s.Value) && after.URL == before.URL, nil
}
