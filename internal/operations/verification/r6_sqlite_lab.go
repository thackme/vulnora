package verification

import (
    "context"
    "errors"

    "github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
    "github.com/YOUR_USERNAME/php-assessment/internal/r6sqlite"
)

// R6SQLiteLab is executable only with scanner-provided loopback authorization.
// The definition contains no SQL text, arbitrary URL or body. The verifier
// independently enforces source hashes, fixed GET-only inputs, and 15 requests.
func R6SQLiteLab(_ contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
    settings, ok := contract.R6SQLiteSettingsFrom(ctx)
    if !ok {
        return nil, errors.New("R6 SQLite operator requires scanner-owned approval")
    }
    ev, err := r6sqlite.Run(ctx, settings.Target, settings.LabDir, settings.Timeout)
    contract.PublishR6SQLiteEvidence(ctx, ev)
    if err != nil {
        return false, nil // preserve safe diagnostic as inconclusive
    }
    return ev.Status == "confirmed_bounded_sql_query_effect", nil
}
