package profile

import (
	"context"
	"fmt"
	"time"
)

// AssessmentPlan joins offline configuration checks with optional, read-only
// endpoint preflight. It NEVER executes vulnerability verification workflows.
type AssessmentPlan struct {
	ProfileID string                `json:"profile_id"`
	Target    string                `json:"target,omitempty"`
	Mode      string                `json:"mode"`
	Entries   []AssessmentPlanEntry `json:"entries"`
	Summary   AssessmentPlanSummary `json:"summary"`
	Note      string                `json:"note"`
}

type AssessmentPlanEntry struct {
	WorkflowID       string `json:"workflow_id"`
	Category         string `json:"category,omitempty"`
	Endpoint         string `json:"endpoint,omitempty"`
	Parameter        string `json:"parameter,omitempty"`
	OfflineOutcome   string `json:"offline_outcome"`
	PreflightOutcome string `json:"preflight_outcome,omitempty"`
	HTTPStatus       int    `json:"http_status,omitempty"`
	Decision         string `json:"decision"`
	Reason           string `json:"reason"`
}

type AssessmentPlanSummary struct {
	Total                  int `json:"total"`
	Eligible               int `json:"eligible"`
	NeedsApproval          int `json:"needs_approval"`
	NeedsCanary            int `json:"needs_canary"`
	NeedsInputConfirmation int `json:"needs_input_confirmation"`
	Blocked                int `json:"blocked"`
	ManualReview           int `json:"manual_review"`
	NotPreflighted         int `json:"not_preflighted"`
}

// BuildAssessmentPlan requires explicit preflight consent for even harmless
// network GETs. Offline planning remains available without -active.
func (p Loaded) BuildAssessmentPlan(ctx context.Context, target string, active bool, preflight bool, canary, marker string, timeout time.Duration) (AssessmentPlan, error) {
	result := AssessmentPlan{ProfileID: p.Manifest.ID, Target: target, Mode: "offline", Note: "Planning outcomes are not vulnerability findings. Approved active verification requires a separate scan."}
	if target != "" {
		if err := p.ValidateTarget(target, true); err != nil {
			return result, err
		}
	}
	if preflight && target == "" {
		return result, fmt.Errorf("endpoint preflight requires -u")
	}
	if preflight && !active {
		return result, fmt.Errorf("endpoint preflight requires explicit -active approval")
	}
	offline := p.Readiness(active, canary, marker)
	var online []PreflightEntry
	if preflight {
		var err error
		online, err = p.Preflight(ctx, target, active, canary, marker, timeout)
		if err != nil {
			return result, err
		}
		result.Mode = "read_only_preflight"
	}
	for i, check := range p.Manifest.Checks {
		entry := AssessmentPlanEntry{WorkflowID: check.WorkflowID, OfflineOutcome: offline[i].Outcome, Decision: "not_preflighted", Reason: "configuration checked offline; use -preflight -active to inspect approved endpoints"}
		if check.Discovery != nil {
			entry.Category = check.Discovery.Category
			entry.Endpoint = check.Discovery.PathSuffix
			entry.Parameter = check.Discovery.Parameter
		}
		switch offline[i].Outcome {
		case "needs_approval":
			entry.Decision = "needs_approval"
			entry.Reason = offline[i].Reason
		case "needs_canary":
			entry.Decision = "needs_canary"
			entry.Reason = offline[i].Reason
		}
		if preflight {
			observed := online[i]
			entry.PreflightOutcome = observed.Outcome
			entry.HTTPStatus = observed.HTTPStatus
			if observed.Endpoint != "" {
				entry.Endpoint = observed.Endpoint
			}
			// Configuration blockers always take precedence over reachability hints.
			if entry.Decision == "not_preflighted" {
				switch observed.Outcome {
				case "reachable_input_hint":
					entry.Decision = "eligible_for_controlled_verification"
					entry.Reason = "approved endpoint responded and input-name hint matched; runtime, controls and vulnerability remain unverified"
				case "input_required_unverified", "reachable_input_unverified":
					entry.Decision = "needs_input_confirmation"
					entry.Reason = observed.Reason
				case "endpoint_missing", "out_of_scope", "authentication_required", "redirect_not_followed":
					entry.Decision = "blocked"
					entry.Reason = observed.Reason
				default:
					entry.Decision = "manual_review"
					entry.Reason = observed.Reason
				}
			}
		}
		result.Entries = append(result.Entries, entry)
		result.Summary.Total++
		switch entry.Decision {
		case "eligible_for_controlled_verification":
			result.Summary.Eligible++
		case "needs_approval":
			result.Summary.NeedsApproval++
		case "needs_canary":
			result.Summary.NeedsCanary++
		case "needs_input_confirmation":
			result.Summary.NeedsInputConfirmation++
		case "blocked":
			result.Summary.Blocked++
		case "manual_review":
			result.Summary.ManualReview++
		case "not_preflighted":
			result.Summary.NotPreflighted++
		}
	}
	return result, nil
}
