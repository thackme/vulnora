package verification

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
)

// SQLRegionRule describes a bounded application-result region.
// Tag supports a single HTML tag, not a general CSS selector.
// ReflectionPrefix is an explicitly configured prefix pattern,
// anchored at the beginning of each extracted region.
type SQLRegionRule struct {
	Tag              string
	ReflectionPrefix string
}

// SQLRegionSample contains transient response data.
// Bodies must not be serialized into public assessment evidence.
type SQLRegionSample struct {
	Status     int
	Redirected bool
	Body       string
}

// SQLRegionEvidence contains metadata only, never response bodies.
type SQLRegionEvidence struct {
	Outcome              string `json:"outcome"`
	Reason               string `json:"reason"`
	BaselineStable       bool   `json:"baseline_stable"`
	TrueRepeatable       bool   `json:"true_repeatable"`
	FalseRepeatable      bool   `json:"false_repeatable"`
	BaselineEqualsTrue   bool   `json:"baseline_equals_true"`
	TrueDiffersFalse     bool   `json:"true_differs_false"`
	FalseRegionAbsent    bool   `json:"false_region_absent"`
	DifferentialObserved bool   `json:"differential_observed"`
	ComparisonMode       string `json:"comparison_mode"`
}

// sqlRegionValue represents one extracted region.
// Present=false differs from an empty, malformed, or invalid region.
type sqlRegionValue struct {
	Present bool
	Value   string
}

func extractSQLRegion(body string, rule SQLRegionRule) (sqlRegionValue, error) {
	if len(body) > 1024*1024 {
		return sqlRegionValue{}, errors.New("response body exceeds region limit")
	}

	tag := strings.ToLower(strings.TrimSpace(rule.Tag))
	validTag := regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)
	if !validTag.MatchString(tag) {
		return sqlRegionValue{}, errors.New("invalid region tag")
	}

	// This deliberately supports a narrowly bounded HTML region type.
	// It is not a general-purpose HTML or CSS selector parser.
	expression := `(?is)<` + tag +
		`(?:\s+[^<>]*)?\s*>(.*?)</` + tag + `\s*>`

	matches := regexp.MustCompile(expression).FindAllStringSubmatch(body, 17)
	if len(matches) > 16 {
		return sqlRegionValue{}, errors.New("too many result regions")
	}
	if len(matches) == 0 {
		return sqlRegionValue{Present: false}, nil
	}

	var prefix *regexp.Regexp
	if rule.ReflectionPrefix != "" {
		if len(rule.ReflectionPrefix) > 256 {
			return sqlRegionValue{}, errors.New("reflection prefix too long")
		}
		parsed, err := regexp.Compile(`(?is)\A(?:` + rule.ReflectionPrefix + `)`)
		if err != nil {
			return sqlRegionValue{}, fmt.Errorf("invalid reflection prefix: %w", err)
		}
		if parsed.MatchString("") {
			return sqlRegionValue{}, errors.New("reflection prefix matches empty text")
		}
		prefix = parsed
	}

	values := make([]string, 0, len(matches))
	for _, match := range matches {
		value := strings.TrimSpace(match[1])

		if prefix != nil {
			location := prefix.FindStringIndex(value)
			if location == nil || location[0] != 0 {
				return sqlRegionValue{}, errors.New(
					"configured reflection prefix not found",
				)
			}
			value = value[location[1]:]
		}

		// Strip markup, then decode entities and normalize whitespace.
		value = regexp.MustCompile(`(?s)<[^>]*>`).ReplaceAllString(value, " ")
		value = html.UnescapeString(value)
		value = strings.Join(strings.Fields(value), " ")

		if value == "" {
			return sqlRegionValue{}, errors.New("result region is empty")
		}
		values = append(values, value)
	}

	return sqlRegionValue{
		Present: true,
		Value:   strings.Join(values, "\n"),
	}, nil
}

// CompareSQLRegions evaluates six already collected, bounded responses.
// Their order is baseline, baseline repeat, true A, true B,
// false A, false B. It performs no network requests.
func CompareSQLRegions(
	rule SQLRegionRule,
	baseline, baselineRepeat SQLRegionSample,
	trueA, trueB SQLRegionSample,
	falseA, falseB SQLRegionSample,
) SQLRegionEvidence {
	result := SQLRegionEvidence{
		Outcome:        "inconclusive",
		Reason:         "unverified response",
		ComparisonMode: "configured_html_region",
	}

	samples := []SQLRegionSample{
		baseline, baselineRepeat, trueA, trueB, falseA, falseB,
	}

	for _, sample := range samples {
		if sample.Status != 200 || sample.Redirected {
			result.Reason = "non-200 response or redirect"
			return result
		}
		if len(sample.Body) == 0 {
			result.Reason = "empty HTTP response"
			return result
		}
		lowered := strings.ToLower(sample.Body)
		if strings.Contains(lowered, `type="password"`) ||
			strings.Contains(lowered, `type='password'`) {
			result.Reason = "possible authentication page"
			return result
		}
	}

	extracted := make([]sqlRegionValue, 0, 6)
	for _, sample := range samples {
		value, err := extractSQLRegion(sample.Body, rule)
		if err != nil {
			result.Reason = "region extraction invalid: " + err.Error()
			return result
		}
		extracted = append(extracted, value)
	}

	b, br := extracted[0], extracted[1]
	t, tr := extracted[2], extracted[3]
	f, fr := extracted[4], extracted[5]

	if !b.Present || !br.Present || !t.Present || !tr.Present {
		result.Reason = "baseline or true result region missing"
		return result
	}

	result.BaselineStable = b == br
	result.TrueRepeatable = t == tr
	result.FalseRepeatable = f == fr
	result.BaselineEqualsTrue = b == t
	result.TrueDiffersFalse = t != f
	result.FalseRegionAbsent = !f.Present && !fr.Present

	if !result.BaselineStable ||
		!result.TrueRepeatable ||
		!result.FalseRepeatable {
		result.Reason = "result regions not repeatable"
		return result
	}

	result.Outcome = "not_observed"

	if !result.TrueDiffersFalse {
		result.Reason = "true and false regions equivalent"
		return result
	}

	if !result.BaselineEqualsTrue {
		result.Reason = "true region differs from baseline"
		return result
	}

	result.DifferentialObserved = true
	result.Outcome = "observed"
	result.Reason = "repeatable application-result differential; exploitability not confirmed"
	return result
}
