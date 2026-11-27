package assessment

import (
	"math"
	"strings"
)

// CVSSRating is optional, source-attributed vulnerability scoring. It is not
// inferred from a source severity string. For advisory findings its score is a
// reference rating, not target-confirmed impact.
type CVSSRating struct {
	Version          string  `json:"version"`
	Vector           string  `json:"vector"`
	Score            float64 `json:"score"`
	Source           string  `json:"source"`
	RatingType       string  `json:"rating_type,omitempty"`
	Assumptions      string  `json:"assumptions,omitempty"`
	ObservedEvidence string  `json:"observed_evidence,omitempty"`
}

func validatedCVSS(input *CVSSRating, advisory bool) *CVSSRating {
	if input == nil || strings.TrimSpace(input.Source) == "" {
		return nil
	}
	v := *input
	v.Vector = strings.TrimSpace(v.Vector)
	v.Source = strings.TrimSpace(v.Source)
	switch v.Version {
	case "3.1":
		score, ok := scoreCVSS31(v.Vector)
		if !ok {
			return nil
		}
		// Recalculate from the complete standard vector rather than trusting a
		// numeric score supplied by an untrusted scan report.
		v.Score = score
		if v.RatingType == "" {
			v.RatingType = "source_vector_calculated"
		}
	case "4.0":
		// V4 scoring is intentionally not estimated without a verified published
		// score. This format carries a *reference* only, not local computation.
		if !advisory || !validCVSS40Vector(v.Vector) || v.Score < 0 || v.Score > 10 || math.IsNaN(v.Score) || math.IsInf(v.Score, 0) || !strings.HasPrefix(v.Source, "https://") {
			return nil
		}
		v.RatingType = "published_advisory_reference"
	default:
		return nil
	}
	if advisory {
		v.RatingType = "advisory_reference_" + v.RatingType
	}
	return &v
}

// scoreCVSS31 implements the FIRST CVSS v3.1 base score equations. It only
// scores a complete base vector: AV, AC, PR, UI, S, C, I, A, no duplicates,
// no temporal or environmental metrics. Roundup follows the v3.1 0.1 rule.
func scoreCVSS31(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.1/") {
		return 0, false
	}
	m := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(vector, "CVSS:3.1/"), "/") {
		fields := strings.Split(part, ":")
		if len(fields) != 2 || fields[0] == "" || fields[1] == "" {
			return 0, false
		}
		if _, exists := m[fields[0]]; exists {
			return 0, false
		}
		m[fields[0]] = fields[1]
	}
	if len(m) != 8 {
		return 0, false
	}
	pick := func(k string, vals map[string]float64) (float64, bool) { v, ok := vals[m[k]]; return v, ok }
	av, ok := pick("AV", map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2})
	if !ok {
		return 0, false
	}
	ac, ok := pick("AC", map[string]float64{"L": .77, "H": .44})
	if !ok {
		return 0, false
	}
	ui, ok := pick("UI", map[string]float64{"N": .85, "R": .62})
	if !ok {
		return 0, false
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, false
	}
	prUnchanged := map[string]float64{"N": .85, "L": .62, "H": .27}
	prChanged := map[string]float64{"N": .85, "L": .68, "H": .5}
	prMap := prUnchanged
	if scope == "C" {
		prMap = prChanged
	}
	pr, ok := pick("PR", prMap)
	if !ok {
		return 0, false
	}
	effects := map[string]float64{"H": .56, "L": .22, "N": 0}
	c, ok := pick("C", effects)
	if !ok {
		return 0, false
	}
	i, ok := pick("I", effects)
	if !ok {
		return 0, false
	}
	a, ok := pick("A", effects)
	if !ok {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if scope == "C" {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploit := 8.22 * av * ac * pr * ui
	base := impact + exploit
	if scope == "C" {
		base = 1.08 * base
	}
	if base > 10 {
		base = 10
	}
	// Per CVSS 3.1 definition, rounding to one decimal uses ceiling of the
	// smallest 0.1 above input; avoid binary floating inaccuracies.
	return math.Ceil(base*10-1e-9) / 10, true
}

// validCVSS40Vector accepts complete CVSS v4 base-vector metadata. Vulnora
// does not independently calculate the v4 score: only an attributed advisory
// score may be displayed as a published reference.
// validCVSS40Vector validates the mandatory v4 base metrics plus optional
// threat, environmental and supplemental metrics. Published NVD vectors
// commonly include optional metrics set to X (Not Defined).
func validCVSS40Vector(vector string) bool {
	if !strings.HasPrefix(vector, "CVSS:4.0/") {
		return false
	}
	mandatory := map[string]string{
		"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
		"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
	}
	optional := map[string]string{
		"E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
		"MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
		"MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XHLNS", "MSA": "XHLNS",
		"S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH",
	}
	supplementalU := map[string]bool{"X": true, "Clear": true, "Green": true, "Amber": true, "Red": true}
	seen := map[string]bool{}
	for _, part := range strings.Split(strings.TrimPrefix(vector, "CVSS:4.0/"), "/") {
		fields := strings.SplitN(part, ":", 2)
		if len(fields) != 2 || fields[0] == "" || seen[fields[0]] {
			return false
		}
		key, value := fields[0], fields[1]
		seen[key] = true
		if allowed, ok := mandatory[key]; ok {
			if len(value) != 1 || !strings.Contains(allowed, value) {
				return false
			}
			continue
		}
		if key == "U" {
			if !supplementalU[value] {
				return false
			}
			continue
		}
		if allowed, ok := optional[key]; ok {
			if len(value) != 1 || !strings.Contains(allowed, value) {
				return false
			}
			continue
		}
		return false
	}
	for key := range mandatory {
		if !seen[key] {
			return false
		}
	}
	return true
}
