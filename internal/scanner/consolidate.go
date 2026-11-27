package scanner

import (
	"encoding/json"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"strings"
)

// consolidateFindings merges observations of the same vulnerability at the same
// resource and parameter, retaining the stronger status and all distinct proof.
// A potential observation can never upgrade a finding to confirmed.
func consolidateFindings(findings []Finding) []Finding {
	index := make(map[string]int)
	out := make([]Finding, 0, len(findings))
	for _, incoming := range findings {
		incoming.DetectedBy = uniqueStrings(append(incoming.DetectedBy, incoming.RuleID))
		key := findingKey(incoming)
		n, found := index[key]
		if !found {
			incoming.EvidenceRecords = uniqueRecords(incoming.EvidenceRecords)
			index[key] = len(out)
			out = append(out, incoming)
			continue
		}
		current := out[n]
		sources := uniqueStrings(append(append([]string{}, current.DetectedBy...), incoming.DetectedBy...))
		proof := uniqueRecords(append(append([]workflow.EvidenceRecord{}, current.EvidenceRecords...), incoming.EvidenceRecords...))
		pieces := uniqueEvidence(current.Evidence, incoming.Evidence)
		requires := uniqueStrings(append(append([]string{}, current.Requires...), incoming.Requires...))
		// Only confirmed findings may carry provided capabilities.
		if findingRank(incoming.Status) > findingRank(current.Status) {
			current = incoming
		}
		current.DetectedBy = sources
		current.EvidenceRecords = proof
		current.Evidence = strings.Join(pieces, "; additional evidence: ")
		current.Requires = requires
		if current.Status == "confirmed" {
			// Do not inherit capabilities from a merely potential observation.
			for _, f := range findings {
				if findingKey(f) == key && f.Status == "confirmed" {
					current.Provides = uniqueStrings(append(current.Provides, f.Provides...))
				}
			}
		} else {
			current.Provides = nil
		}
		if current.VulnerabilityID == "" {
			current.VulnerabilityID = incoming.VulnerabilityID
		}
		out[n] = current
	}
	return out
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
func uniqueEvidence(values ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
func uniqueRecords(records []workflow.EvidenceRecord) []workflow.EvidenceRecord {
	seen := map[string]bool{}
	var out []workflow.EvidenceRecord
	for _, rec := range records {
		b, _ := json.Marshal(rec)
		key := string(b)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, rec)
	}
	return out
}
