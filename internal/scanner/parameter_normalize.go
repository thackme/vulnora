package scanner

import (
	"net/url"
	"sort"
	"strings"
)

// CanonicalParameterAssessments merges duplicate discovery records by the
// workflow, method, canonical endpoint, and input name. Crawled URLs are kept
// separately in the report. An inconclusive result is never overwritten by a
// no-match result.
func CanonicalParameterAssessments(items []ParameterAssessment) []ParameterAssessment {
	out := make([]ParameterAssessment, 0, len(items))
	positions := map[string]int{}
	for _, item := range items {
		if u, err := url.Parse(item.URL); err == nil && u.Host != "" {
			u.RawQuery = ""
			u.Fragment = ""
			item.URL = u.String()
		}
		item.Method = strings.ToUpper(item.Method)
		key := item.Workflow + "\x00" + item.Method + "\x00" + item.URL + "\x00" + item.Parameter
		if idx, exists := positions[key]; exists {
			if parameterResultRank(item.Outcome) > parameterResultRank(out[idx].Outcome) {
				out[idx] = item
			} else if parameterResultRank(item.Outcome) == parameterResultRank(out[idx].Outcome) && out[idx].Reason == "" && item.Reason != "" {
				out[idx].Reason = item.Reason
			}
			continue
		}
		positions[key] = len(out)
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Parameter < b.Parameter
	})
	return out
}

func parameterResultRank(s string) int {
	switch s {
	case "confirmed", "verified":
		return 6
	case "inconclusive":
		return 5
	case "observed", "potential":
		return 4
	case "not_observed", "no_match":
		return 3
	case "skipped", "not_assessed":
		return 2
	case "not_applicable":
		return 1
	default:
		return 0
	}
}
