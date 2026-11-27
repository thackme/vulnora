package httpops

import (
	"context"
	"errors"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// MultipartBoundary is fixed for deterministic, bounded, non-executable lab payloads.
// Do not use this encoder for arbitrary files or arbitrary field values.
const MultipartBoundary = "VULNORA_BOUNDARY_SAFE_2026"

// MultipartEncode creates one approved file part containing a harmless marker.
// The target endpoint remains an explicit http.request step and must be in scope.
func MultipartEncode(s contract.Step, _ map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	if s.Parameter != "file" || s.Value != "vulnora-proof.txt" || len(s.Body) < 12 || len(s.Body) > 128 || !strings.HasPrefix(s.Body, "VULNORA_") || strings.ContainsAny(s.Body, "\r\n") {
		return nil, errors.New("multipart proof requires approved field, .txt filename and bounded harmless marker")
	}
	return fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--%s--\r\n", MultipartBoundary, s.Parameter, s.Value, s.Body, MultipartBoundary), nil
}
