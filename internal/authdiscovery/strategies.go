package authdiscovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
)

// SQLStrategy names a fixed, bounded boolean input pair. Arbitrary payloads
// are not read from JSON: only registered, reviewed templates can be invoked.
type SQLStrategy struct {
	Name string `json:"name"`
}
type SQLStrategyConfig struct {
	Strategies []SQLStrategy `json:"strategies"`
}
type SQLStrategyResult struct {
	Name             string            `json:"name"`
	Outcome          string            `json:"outcome"`
	Reason           string            `json:"reason"`
	Requests         int               `json:"requests"`
	SemanticEvidence *SemanticEvidence `json:"semantic_evidence,omitempty"`
}

func (s SQLStrategy) inputs(reference string) (string, string, error) {
	if !regexp.MustCompile(`^[0-9]{1,6}$`).MatchString(reference) {
		return "", "", errors.New("strategy reference must be a bounded numeric ID")
	}
	switch s.Name {
	case "numeric_and":
		return reference + " AND 1=1", reference + " AND 1=2", nil
	case "string_and":
		return reference + "' AND '1'='1", reference + "' AND '1'='2", nil
	case "string_and_comment":
		return reference + "' AND '1'='1' -- -", reference + "' AND '1'='2' -- -", nil
	case "string_or_comment_diagnostic":
		return reference + "' OR '1'='1' -- -", reference + "' OR '1'='2' -- -", nil
	default:
		return "", "", fmt.Errorf("unsupported SQL strategy %q", s.Name)
	}
}

// LoadSQLStrategies requires explicit, unique, vetted strategies, with a
// total budget of at most 16 SQL comparison GET requests (4 per strategy).
func LoadSQLStrategies(path string) (SQLStrategyConfig, error) {
	var config SQLStrategyConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return config, err
	}
	if len(b) > 4096 {
		return config, errors.New("SQL strategy configuration exceeds 4 KiB")
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&config); err != nil {
		return config, fmt.Errorf("SQL strategy configuration: %w", err)
	}
	var extra any
	if err = d.Decode(&extra); err == nil {
		return config, errors.New("SQL strategy configuration contains extra JSON data")
	}
	if len(config.Strategies) < 1 || len(config.Strategies) > 4 {
		return config, errors.New("SQL strategies must contain between 1 and 4 entries")
	}
	seen := map[string]bool{}
	for _, s := range config.Strategies {
		if seen[s.Name] {
			return config, fmt.Errorf("duplicate SQL strategy %q", s.Name)
		}
		seen[s.Name] = true
		if _, _, err = s.inputs("1"); err != nil {
			return config, err
		}
	}
	return config, nil
}
