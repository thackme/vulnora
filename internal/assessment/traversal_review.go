package assessment

// Classify only the diagnostics emitted by the existing bounded workflow.
// Unrecognized or incomplete source records cannot establish a negative control.
// No new probes are issued and even a marker match is only an observation.
func reviewTraversalEvidence(e EvidenceEntry, sourceStatus, reason string) EvidenceEntry {
	e.Exploitability = "not_established"
	e.Limitations = "Controlled marker response only; arbitrary file access and directory boundary crossing are not established."
	e.Remediation = "Use fixed file identifiers and enforce canonical path containment."
	switch e.Classification {
	case "observed", "not_observed", "not_demonstrated":
		matched := (e.Classification == "observed" && reason == "controlled canary marker observed") || (e.Classification == "not_observed" && reason == "bounded controls completed without marker observation")
		if sourceStatus != "completed" || !matched || e.Endpoint == "" || e.Parameter == "" {
			e.Classification = "inconclusive"
			e.Evidence += "; required completed-source diagnostic or binding not established"
		}
	case "inconclusive", "skipped", "not_assessed":
	default:
		e.Classification = "inconclusive"
		e.Evidence += "; unrecognized outcome"
	}
	return e
}
