package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/inputinventory"
)

type selectionRow struct {
	FormID    string `json:"form_id"`
	Method    string `json:"method"`
	Endpoint  string `json:"endpoint"`
	Parameter string `json:"parameter"`
	Decision  string `json:"decision"`
}
type dependencyRow struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
}
type selectionFile struct {
	Rows         []selectionRow  `json:"rows"`
	Dependencies []dependencyRow `json:"dependency_review"`
}
type selectionProof struct {
	Status        string            `json:"status"`
	Target        string            `json:"target"`
	SourceHashes  map[string]string `json:"source_sha256"`
	SelectedForm  string            `json:"selected_form"`
	HeldForms     []string          `json:"held_forms"`
	VerifiedSteps []string          `json:"verified_steps"`
	Decision      string            `json:"execution_decision"`
	Scope         string            `json:"scope"`
}

func reviewWorkflowSelection(selectionPath, workflowPath, executionPath string) (selectionProof, error) {
	out := selectionProof{Status: "failed"}
	var selectFile selectionFile
	if err := readJSON(selectionPath, &selectFile); err != nil {
		return out, err
	}
	b, err := os.ReadFile(workflowPath)
	if err != nil {
		return out, err
	}
	plan, err := inputinventory.ParseReviewedWorkflow(b)
	if err != nil {
		return out, err
	}
	var execution inputinventory.WorkflowExecution
	if err = readJSON(executionPath, &execution); err != nil {
		return out, err
	}
	if len(plan.Steps) != 2 || plan.Version != 1 || plan.Steps[0].Operation != "response.compare" || plan.Steps[1].Operation != "response.header_observe" || plan.Steps[1].DependsOn != plan.Steps[0].ID || plan.Steps[1].When != "observed" || plan.Steps[0].FormID != plan.Steps[1].FormID {
		return out, fmt.Errorf("selected workflow is not a two-step observed-only same-form dependency")
	}
	if len(selectFile.Dependencies) != 1 || selectFile.Dependencies[0].From != plan.Steps[0].ID || selectFile.Dependencies[0].To != plan.Steps[1].ID || selectFile.Dependencies[0].Status != "conditional_candidate_review" {
		return out, fmt.Errorf("dependency provenance does not match generated plan")
	}
	chosen := 0
	held := []string{}
	var selected selectionRow
	for _, row := range selectFile.Rows {
		switch row.Decision {
		case "candidate_review":
			if row.Method != "GET" || row.FormID != plan.Steps[0].FormID {
				return out, fmt.Errorf("selected form does not match candidate")
			}
			chosen++
			selected = row
		case "needs_approval":
			held = append(held, row.FormID)
		default:
			return out, fmt.Errorf("unexpected selection state %q", row.Decision)
		}
	}
	if chosen != 1 || len(held) == 0 || selected.Endpoint == "" || selected.Parameter == "" {
		return out, fmt.Errorf("missing unique eligible GET form or held approval")
	}
	if execution.Mode != "reviewed_conditional_workflow" || execution.Target != plan.Target || execution.Decision != "completed" || len(execution.SkippedSteps) != 0 || len(execution.Steps) != 2 || execution.AssessmentRequests > plan.MaxAssessmentRequests || execution.NetworkRequests > plan.MaxNetworkRequests || execution.MaxAssessmentRequests != plan.MaxAssessmentRequests || execution.MaxNetworkRequests != plan.MaxNetworkRequests || execution.AssessmentRequests <= 0 || execution.NetworkRequests <= 0 {
		return out, fmt.Errorf("invalid conditional execution or request budgets")
	}
	assessmentSum, networkSum := 0, 0
	for i, step := range execution.Steps {
		assessmentSum += step.AssessmentRequests
		networkSum += step.NetworkRequests
		planned := plan.Steps[i]
		if step.ID != planned.ID || step.Operation != planned.Operation || step.Assessment == nil || step.Assessment.FormID != selected.FormID || step.Assessment.Endpoint != selected.Endpoint || step.Assessment.Parameter != selected.Parameter {
			return out, fmt.Errorf("executed step %d does not match selected form/binding", i)
		}
	}
	if assessmentSum != execution.AssessmentRequests || networkSum != execution.NetworkRequests {
		return out, fmt.Errorf("execution step-level request totals do not match report")
	}
	if execution.Steps[0].Decision != "comparison_observed" || execution.Steps[1].Decision != "header_observed" {
		return out, fmt.Errorf("unexpected comparison/header observation decisions")
	}
	sourceHash := map[string]string{}
	for _, p := range []string{selectionPath, workflowPath, executionPath} {
		raw, err := os.ReadFile(p)
		if err != nil {
			return out, err
		}
		sum := sha256.Sum256(raw)
		sourceHash[p] = hex.EncodeToString(sum[:])
	}
	out = selectionProof{Status: "passed_scoped", Target: plan.Target, SourceHashes: sourceHash, SelectedForm: selected.FormID, HeldForms: held, VerifiedSteps: []string{plan.Steps[0].ID, plan.Steps[1].ID}, Decision: execution.Decision, Scope: "approved_private_lab_selected_GET_form_only; runtime result does not prove vulnerability or generalized chaining"}
	if !strings.HasPrefix(plan.Target, "http://127.0.0.1:") {
		out.Scope = "approved_private_literal_ip_lab_only; runtime result does not prove vulnerability or generalized chaining"
	}
	return out, nil
}
