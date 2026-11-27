package scanner

import (
	"net/url"
	"sort"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/assessment"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

// CapabilityLink summarizes an explicitly declared workflow prerequisite.
// A verified link is an evidence relationship, NOT proof of a further exploit
// or an automatically executed attack chain.
type CapabilityLink struct {
	Capability         string   `json:"capability"`
	ProducerWorkflow   string   `json:"producer_workflow,omitempty"`
	ProducerURL        string   `json:"producer_url,omitempty"`
	ConsumerWorkflow   string   `json:"consumer_workflow"`
	ConsumerURL        string   `json:"consumer_url,omitempty"`
	Outcome            string   `json:"outcome"` // verified_dependency, blocked, not_verified, resource_mismatch
	Reason             string   `json:"reason,omitempty"`
	EvidenceOperations []string `json:"evidence_operations,omitempty"`
}

// CorrelateCapabilities uses only current-scan confirmed capability grants and
// current-scan confirmed downstream findings. It never invents capabilities.
func CorrelateCapabilities(defs []workflow.Definition, caps []assessment.Capability, findings []Finding) []CapabilityLink {
	byName := make(map[string]assessment.Capability, len(caps))
	for _, c := range caps {
		byName[c.Name] = c
	}
	var out []CapabilityLink
	for _, def := range defs {
		if def.Requires == "" {
			continue
		}
		link := CapabilityLink{Capability: def.Requires, ConsumerWorkflow: def.ID}
		producer, granted := byName[def.Requires]
		if !granted {
			link.Outcome = "blocked"
			link.Reason = "prerequisite not verified in this scan"
			out = append(out, link)
			continue
		}
		link.ProducerWorkflow = producer.SourceWorkflow
		link.ProducerURL = redactEvidenceURL(producer.SourceURL)
		link.EvidenceOperations = append([]string(nil), producer.EvidenceOperations...)
		link.Outcome = "not_verified"
		link.Reason = "dependent workflow has no confirmed evidence"
		mismatch := false
		for _, f := range findings {
			if f.Status != "confirmed" || !contains(f.DetectedBy, def.ID) && f.RuleID != def.ID {
				continue
			}
			if !sameResource(producer.SourceURL, f.URL) {
				mismatch = true
				continue
			}
			hasProof := false
			for _, e := range f.EvidenceRecords {
				if e.Observation == "condition satisfied" && strings.HasPrefix(e.Operation, "verify.") {
					hasProof = true
					break
				}
			}
			if !hasProof {
				continue
			}
			link.ConsumerURL = redactEvidenceURL(f.URL)
			link.Outcome = "verified_dependency"
			link.Reason = ""
			break
		}
		if link.Outcome != "verified_dependency" && mismatch {
			link.Outcome = "resource_mismatch"
			link.Reason = "producer and dependent verification target different resources"
		}
		out = append(out, link)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ConsumerWorkflow < out[j].ConsumerWorkflow })
	return out
}

func sameResource(a, b string) bool {
	x, e1 := url.Parse(a)
	y, e2 := url.Parse(b)
	return e1 == nil && e2 == nil && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host) && x.EscapedPath() == y.EscapedPath()
}

// Only the exported URL is redacted. Raw URLs remain available internally to
// construct requests and enforce scope. The names of tested parameters remain.
func redactEvidenceURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	values := u.Query()
	changed := false
	for key := range values {
		k := strings.ToLower(key)
		switch k {
		case "gate", "input", "token", "data", "q", "password", "passwd", "secret", "api_key", "apikey", "authorization", "session", "sessionid", "csrf", "csrf_token", "auth", "jwt", "access_token":
			values.Set(key, "[REDACTED]")
			changed = true
		}
	}
	if !changed {
		// Redact Vulnora-generated probe markers regardless of the field name.
		// Keep user-provided baseline values and fixed boolean comparisons intact.
		for key, items := range values {
			for _, v := range items {
				if strings.HasPrefix(v, "VULNORA_SAFE_") || strings.HasPrefix(v, "VULNORA_APPROVED_POST_SAFE_") {
					values.Set(key, "[REDACTED]")
					changed = true
					break
				}
			}
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = values.Encode()
	return u.String()
}

func redactReportURLs(r *Report) {
	r.Target = redactEvidenceURL(r.Target)
	for i, raw := range r.Checked {
		r.Checked[i] = redactEvidenceURL(raw)
	}
	for i, raw := range r.RuleChecked {
		r.RuleChecked[i] = redactEvidenceURL(raw)
	}
	for i := range r.Endpoints {
		r.Endpoints[i].URL = redactEvidenceURL(r.Endpoints[i].URL)
	}
	for i := range r.Forms {
		r.Forms[i].Page = redactEvidenceURL(r.Forms[i].Page)
		r.Forms[i].Action = redactEvidenceURL(r.Forms[i].Action)
	}
	for i := range r.Findings {
		r.Findings[i].URL = redactEvidenceURL(r.Findings[i].URL)
	}
	for i := range r.Observations {
		r.Observations[i].URL = redactEvidenceURL(r.Observations[i].URL)
	}
	for i := range r.ParameterAssessments {
		r.ParameterAssessments[i].URL = redactEvidenceURL(r.ParameterAssessments[i].URL)
	}
	for i := range r.VerifiedCapabilities {
		r.VerifiedCapabilities[i].SourceURL = redactEvidenceURL(r.VerifiedCapabilities[i].SourceURL)
	}
	for i := range r.ChainAssessments {
		r.ChainAssessments[i].URL = redactEvidenceURL(r.ChainAssessments[i].URL)
	}
	for i := range r.Findings {
		for j := range r.Findings[i].EvidenceRecords {
			r.Findings[i].EvidenceRecords[j].ResourceURL = redactEvidenceURL(r.Findings[i].EvidenceRecords[j].ResourceURL)
		}
	}
	for i := range r.Observations {
		for j := range r.Observations[i].EvidenceRecords {
			r.Observations[i].EvidenceRecords[j].ResourceURL = redactEvidenceURL(r.Observations[i].EvidenceRecords[j].ResourceURL)
		}
	}
	for i := range r.ChainAssessments {
		for j := range r.ChainAssessments[i].EvidenceRecords {
			r.ChainAssessments[i].EvidenceRecords[j].ResourceURL = redactEvidenceURL(r.ChainAssessments[i].EvidenceRecords[j].ResourceURL)
		}
	}
	for i := range r.AssessmentResults {
		r.AssessmentResults[i].ResourceURL = redactEvidenceURL(r.AssessmentResults[i].ResourceURL)
	}
}
