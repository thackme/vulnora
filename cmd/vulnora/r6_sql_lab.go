package main

import (
    "context"
    "time"
    "github.com/YOUR_USERNAME/php-assessment/internal/r6sqlite"
    "github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

const r6LabRequestBudget = r6sqlite.RequestBudget

// Compatibility wrappers for explicit R6 diagnostics and existing tests.
// Default automatic execution is owned by the workflow engine.
func validateR6SQLLabMode(target, scope, output string, active, authorized bool, maxRequests, maxActive int) error {
    return r6sqlite.Validate(target, scope, output, active, authorized, maxRequests, maxActive)
}
func r6FixtureSourceContract(labDir string) (string, string, error) {
    return r6sqlite.SourceContract(labDir)
}
func runR6SQLLab(ctx context.Context, baseURL, labDir string, timeout time.Duration) (scanner.R6SQLLabEvidence, error) {
    return r6sqlite.Run(ctx, baseURL, labDir, timeout)
}
