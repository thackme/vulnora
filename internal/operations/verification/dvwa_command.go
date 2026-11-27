package verification

import (
	"context"
	"errors"

	"github.com/YOUR_USERNAME/php-assessment/internal/dvwacmd"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// DVWACommandBounded adapts the pre-existing, independently budgeted DVWA
// command-verification Go implementation to a declarative workflow. No
// workflow-authored command string or destination is accepted.
func DVWACommandBounded(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if step.Value != "low" || step.Input != "" || step.Path != "" || step.Body != "" || step.Parameter != "" || step.Method != "" {
		return nil, errors.New("invalid fixed DVWA command workflow step")
	}
	settings, ok := contract.DVWACommandSettingsFrom(ctx)
	if !ok || !settings.Authorized || !settings.Active || settings.Target == "" {
		return nil, errors.New("DVWA command assessment requires scanner authorization and settings")
	}
	result, err := dvwacmd.Run(ctx, dvwacmd.Options{
		Target: settings.Target, Security: "low", CookieEnv: settings.CookieEnv,
		Authorized: settings.Authorized, Active: settings.Active, Timeout: settings.Timeout,
	})
	diagnostic := contract.DVWACommandDiagnostic{Requests: result.Requests, Outcome: result.Assessment, Reason: result.Reason, Exploitability: result.ExploitabilityAssessment}
	contract.PublishDVWACommandDiagnostic(ctx, diagnostic)
	if err != nil {
		return nil, errors.New("bounded DVWA verification failed prerequisite or transport validation")
	}
	return result.Assessment == "confirmed_lab_post_command_interpretation" && result.SecurityVerifiedBefore && result.SecurityVerifiedAfter, nil
}
