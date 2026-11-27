package authdiscovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"sort"
	"strings"
)

// SemanticRules describes extraction of stable application result fields.
// RE2 capture groups should select record data, excluding reflected request inputs.
type SemanticRules struct {
	RecordPattern string `json:"record_pattern"`
}

// SemanticEvidence records only derived counts/digests. Raw records and bodies are not exported.
type SemanticEvidence struct {
	Rule                        string   `json:"rule"`
	RecordCounts                []int    `json:"record_counts"`
	RecordDigests               []string `json:"record_digests"`
	ControlRelationshipVerified bool     `json:"control_relationship_verified"`
	Explanation                 string   `json:"explanation"`
}

func compileSemanticRule(pattern string) (*regexp.Regexp, error) {
	if len(pattern) == 0 || len(pattern) > 1024 {
		return nil, errors.New("record_pattern must be 1..1024 bytes")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid record_pattern: %w", err)
	}
	if re.NumSubexp() < 1 {
		return nil, errors.New("record_pattern requires at least one capture group for stable record fields")
	}
	if re.MatchString("") {
		return nil, errors.New("record_pattern cannot match an empty string")
	}
	return re, nil
}

// LoadSemanticRules accepts a UTF-8 JSON file with or without BOM.
func LoadSemanticRules(path string) (SemanticRules, error) {
	var rules SemanticRules
	b, err := os.ReadFile(path)
	if err != nil {
		return rules, err
	}
	if len(b) > 8192 {
		return rules, errors.New("semantic rules exceed 8 KiB")
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&rules); err != nil {
		return rules, fmt.Errorf("semantic rules JSON: %w", err)
	}
	var extra any
	if decoder.Decode(&extra) == nil {
		return rules, errors.New("semantic rules contain extra JSON data")
	}
	if _, err = compileSemanticRule(rules.RecordPattern); err != nil {
		return rules, err
	}
	return rules, nil
}

// EvaluateSemanticRecords compares four approved response bodies in known,true,false,missing order.
// Semantic differences are only observations, never standalone SQL injection confirmation.
func EvaluateSemanticRecords(bodies []string, pattern string) (SemanticEvidence, error) {
	ev := SemanticEvidence{Rule: "captured_result_fields", Explanation: "semantic controls require a nonempty known record; true must match known; false and missing must contain no captured records"}
	if len(bodies) != 4 {
		return ev, errors.New("exactly four controlled responses required")
	}
	re, err := compileSemanticRule(pattern)
	if err != nil {
		return ev, err
	}
	for _, body := range bodies {
		matches := re.FindAllStringSubmatch(body, 128)
		values := make([]string, 0, len(matches))
		for _, m := range matches {
			fields := make([]string, 0, len(m)-1)
			for _, v := range m[1:] {
				fields = append(fields, strings.Join(strings.Fields(html.UnescapeString(v)), " "))
			}
			values = append(values, strings.Join(fields, "\x1f"))
		}
		sort.Strings(values)
		sum := sha256.Sum256([]byte(strings.Join(values, "\x1e")))
		ev.RecordCounts = append(ev.RecordCounts, len(values))
		ev.RecordDigests = append(ev.RecordDigests, hex.EncodeToString(sum[:]))
	}
	ev.ControlRelationshipVerified = ev.RecordCounts[0] > 0 && ev.RecordCounts[0] == ev.RecordCounts[1] && ev.RecordDigests[0] == ev.RecordDigests[1] && ev.RecordCounts[2] == 0 && ev.RecordCounts[3] == 0
	return ev, nil
}
