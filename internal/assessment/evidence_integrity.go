package assessment

import "sort"

// EvidenceIntegrity records review gaps without reclassifying source evidence.
type EvidenceIntegrity struct {
	RiskReviewQueue []RiskReviewRow `json:"risk_review_queue"`
	MissingSeverity []string `json:"confirmed_missing_severity"`
	NegativeControlsBySource []SourceControlCount `json:"negative_controls_by_source"`
	Note string `json:"note"`
}

type SourceControlCount struct {
	Source string `json:"source"`
	Count int `json:"count"`
}

func (r UnifiedReport) IntegrityReview() EvidenceIntegrity {
	out := EvidenceIntegrity{MissingSeverity: []string{}, NegativeControlsBySource: []SourceControlCount{}, Note: "SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only."}
	for _, row := range r.Matrix() {
		if row.Group == "confirmed" && row.RiskLevel == "not_rated" { out.MissingSeverity = append(out.MissingSeverity,row.Reference) }
	}
	out.RiskReviewQueue = r.RiskReviewQueue()
	counts := map[string]int{}
	for _, s := range r.Sources { counts[s.File] = 0 }
	for _, e := range r.NegativeControls {
		files := e.SourceFiles
		if len(files) == 0 { files = []string{e.SourceFile} }
		seen := map[string]bool{}
		for _, f := range files { if f != "" && !seen[f] { counts[f]++; seen[f] = true } }
	}
	for source, count := range counts { out.NegativeControlsBySource = append(out.NegativeControlsBySource, SourceControlCount{Source:source,Count:count}) }
	sort.Slice(out.NegativeControlsBySource,func(i,j int)bool{return out.NegativeControlsBySource[i].Source<out.NegativeControlsBySource[j].Source})
	return out
}
