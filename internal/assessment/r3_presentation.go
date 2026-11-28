package assessment

import "strings"

// R3AssessmentRow is a source-attributed, presentation-only view of a bounded
// upload workflow. It must not be counted as a confirmed vulnerability.
type R3AssessmentRow struct {
	SourceFile     string `json:"source_file"`
	Target         string `json:"target"`
	Workflow       string `json:"workflow"`
	Method         string `json:"method,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	Parameter      string `json:"parameter,omitempty"`
	Outcome        string `json:"outcome"`
	Reason         string `json:"reason,omitempty"`
	Authentication string `json:"authentication,omitempty"`
	SecurityLevel  string `json:"security_level,omitempty"`
}

func isR3UploadWorkflow(id string) bool {
	// Other R3 workflows can join the report automatically without adding
	// special-case application paths or interpreting response bodies.
	return strings.HasPrefix(id, "r3-")
}

func buildR3Rows(file string, source sourceReport, authentication string) []R3AssessmentRow {
	level := source.SecurityLevel
	if source.MutillidaeSecurity != nil && source.MutillidaeSecurity.Status == "verified" && source.MutillidaeSecurity.VerifiedLevel != "" {
		level = source.MutillidaeSecurity.VerifiedLevel
	}
	rows := []R3AssessmentRow{}
	covered := map[string]bool{}
	for _, entry := range source.ParameterAssessments {
		if !isR3UploadWorkflow(entry.Workflow) {
			continue
		}
		covered[entry.Workflow] = true
		rows = append(rows, R3AssessmentRow{
			SourceFile: file, Target: source.Target, Workflow: entry.Workflow,
			Method: entry.Method, Endpoint: entry.URL, Parameter: entry.Parameter,
			Outcome: entry.Outcome, Reason: entry.Reason,
			Authentication: authentication, SecurityLevel: level,
		})
	}
	// Workflows skipped before parameter assessment remain visible with the
	// scanner's reason, rather than being silently presented as untested success.
	for _, entry := range source.WorkflowOutcomes {
		if !isR3UploadWorkflow(entry.ID) || covered[entry.ID] {
			continue
		}
		rows = append(rows, R3AssessmentRow{
			SourceFile: file, Target: source.Target, Workflow: entry.ID,
			Endpoint: source.Target, Outcome: entry.Outcome, Reason: entry.Reason,
			Authentication: authentication, SecurityLevel: level,
		})
	}
	return rows
}
