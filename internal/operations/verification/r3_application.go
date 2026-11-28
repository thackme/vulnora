package verification

import (
    "context"
    "errors"
    "github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// R3ApplicationUpload is only a registry declaration. The scanner must
// validate the discovered form, exact operator approval and shared budgets.
// Direct workflow execution must never initiate a state-changing upload.
func R3ApplicationUpload(_ contract.Step, _ map[string]any, _ contract.Fetch, _ context.Context) (any,error) {
    return nil, errors.New("R3 application multipart testing requires scanner-owned approval and budget")
}
