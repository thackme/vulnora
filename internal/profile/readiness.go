package profile

import (
	"fmt"
	"strings"
)

// ReadinessEntry is an offline check: no target content has been observed.
type ReadinessEntry struct {
	WorkflowID          string `json:"workflow_id"`
	Outcome             string `json:"outcome"`
	Reason              string `json:"reason"`
	ConfiguredPath      string `json:"configured_path,omitempty"`
	ConfiguredParameter string `json:"configured_parameter,omitempty"`
}

// Readiness does not claim the endpoint exists or that a test will succeed.
func (p Loaded) Readiness(active bool, canary, marker string) []ReadinessEntry {
	items := make([]ReadinessEntry, 0, len(p.Manifest.Checks))
	for _, c := range p.Manifest.Checks {
		item := ReadinessEntry{WorkflowID: c.WorkflowID, Outcome: "configured_unverified", Reason: "profile and workflow definition valid offline; endpoint, runtime and response prerequisites not checked"}
		if c.Discovery != nil {
			item.ConfiguredPath = c.Discovery.PathSuffix
			item.ConfiguredParameter = c.Discovery.Parameter
		}
		if c.Mode == "active" && !active {
			item.Outcome = "needs_approval"
			item.Reason = "active checks require explicit -active authorization"
		} else if c.WorkflowID == "mapped-approved-fi-canary" && (strings.TrimSpace(canary) == "" || strings.TrimSpace(marker) == "") {
			item.Outcome = "needs_canary"
			item.Reason = "file-read verification needs both -fi-canary and -fi-marker"
		} else if c.PortableSQL != nil || c.WorkflowID == "mapped-approved-sql-boolean" {
			item.Reason = "configuration valid offline; SQL database driver, expected controls and endpoint response must be verified during assessment"
		}
		items = append(items, item)
	}
	return items
}

func ReadinessSummary(items []ReadinessEntry) string {
	counts := map[string]int{}
	for _, item := range items {
		counts[item.Outcome]++
	}
	return fmt.Sprintf("checks=%d | configured_unverified=%d | needs_approval=%d | needs_canary=%d", len(items), counts["configured_unverified"], counts["needs_approval"], counts["needs_canary"])
}
