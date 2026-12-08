package workflow

import (
	"errors"
	"regexp"
	"strings"
)

// A confirmed_when expression is either a single saved step name (legacy)
// or a boolean expression over saved step names:
//
//	a && b      both true
//	a || b      either true ("&&" binds tighter than "||")
//	!a          a is false
//
// Parentheses are not supported; keep expressions small and readable.

var conditionName = regexp.MustCompile(`^!?[A-Za-z][A-Za-z0-9_]{0,63}$`)

// IsExpression reports whether confirmed_when uses operators.
func IsExpression(expr string) bool {
	return strings.ContainsAny(expr, "&|!") || strings.Contains(strings.TrimSpace(expr), " ")
}

type term struct {
	name   string
	negate bool
}

func parseCondition(expr string) ([][]term, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, errors.New("empty confirmed_when")
	}
	var or [][]term
	for _, clause := range strings.Split(expr, "||") {
		var and []term
		for _, raw := range strings.Split(clause, "&&") {
			t := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
			if !conditionName.MatchString(t) {
				return nil, errors.New("confirmed_when: invalid term " + strings.TrimSpace(raw))
			}
			and = append(and, term{name: strings.TrimPrefix(t, "!"), negate: strings.HasPrefix(t, "!")})
		}
		or = append(or, and)
	}
	if n := countTerms(or); n > 8 {
		return nil, errors.New("confirmed_when: at most 8 terms")
	}
	return or, nil
}

func countTerms(or [][]term) int {
	n := 0
	for _, a := range or {
		n += len(a)
	}
	return n
}

// ConditionNames lists every step name an expression refers to.
func ConditionNames(expr string) []string {
	or, err := parseCondition(expr)
	if err != nil {
		return []string{expr}
	}
	var out []string
	for _, a := range or {
		for _, t := range a {
			out = append(out, t.name)
		}
	}
	return out
}

// PositiveConditionNames lists names that must be TRUE in at least one
// clause; these carry the evidence for a positive result.
func PositiveConditionNames(expr string) []string {
	or, err := parseCondition(expr)
	if err != nil {
		return []string{expr}
	}
	var out []string
	for _, a := range or {
		for _, t := range a {
			if !t.negate {
				out = append(out, t.name)
			}
		}
	}
	return out
}

// EvaluateCondition evaluates an expression against boolean step results.
// A referenced step that is missing or not boolean makes it fail closed.
func EvaluateCondition(expr string, values map[string]any) (bool, bool) {
	or, err := parseCondition(expr)
	if err != nil {
		return false, false
	}
	for _, and := range or {
		all := true
		for _, t := range and {
			b, ok := values[t.name].(bool)
			if !ok {
				return false, false
			}
			if b == t.negate {
				all = false
			}
		}
		if all {
			return true, true
		}
	}
	return false, true
}
