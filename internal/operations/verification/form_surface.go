package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// FormSurface is read-only applicability analysis. A matching form is never
// evidence of upload bypass, unserialize(), or authentication weakness.
func FormSurface(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	surface, ok := contract.FormSurfaceFrom(ctx)
	if !ok {
		return nil, errors.New("form discovery context unavailable")
	}
	if step.Value != "upload" && step.Value != "serialized_input" && step.Value != "authentication" {
		return nil, errors.New("unsupported form surface category")
	}
	hasFile, hasPassword, hasIdentity, hasSerialized := false, false, false, false
	for _, c := range surface.Controls {
		name, typ := strings.ToLower(c.Name), strings.ToLower(c.Type)
		if typ == "file" {
			hasFile = true
		}
		if typ == "password" || c.Role == "sensitive_input" && strings.Contains(name, "pass") {
			hasPassword = true
		}
		if name == "username" || name == "email" || name == "login" || name == "user" {
			hasIdentity = true
		}
		switch name {
		case "serialized", "serialized_data", "serialized_object", "php_object", "object_data":
			hasSerialized = true
		}
	}
	switch step.Value {
	case "upload":
		return strings.EqualFold(surface.Method, "POST") && hasFile && strings.Contains(strings.ToLower(surface.Enctype), "multipart/form-data"), nil
	case "authentication":
		return strings.EqualFold(surface.Method, "POST") && hasPassword && hasIdentity, nil
	default:
		return hasSerialized, nil
	}
}
