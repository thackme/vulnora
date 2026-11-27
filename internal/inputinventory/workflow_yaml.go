package inputinventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"io"
)

// ParseReviewedWorkflow accepts strict JSON or a deliberately restricted YAML
// mapping/list subset. It rejects aliases, tags, flow collections, duplicate
// keys and unsupported fields. Workflow definitions are never authorization.
func ParseReviewedWorkflow(data []byte) (ReviewedWorkflow, error) {
	var out ReviewedWorkflow
	if len(data) > 65536 || !utf8.Valid(data) {
		return out, fmt.Errorf("workflow exceeds 64 KiB or contains invalid UTF-8")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return out, fmt.Errorf("empty workflow")
	}
	if trimmed[0] == '{' {
		return decodeStrictWorkflow(trimmed)
	}
	raw, err := parseReviewedWorkflowYAML(trimmed)
	if err != nil {
		return out, err
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return out, err
	}
	return decodeStrictWorkflow(encoded)
}

func yamlScalar(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty YAML value")
	}
	if strings.HasPrefix(s, "\"") {
		v, e := strconv.Unquote(s)
		if e != nil {
			return nil, e
		}
		return v, nil
	}
	if strings.HasPrefix(s, "'") {
		if len(s) < 2 || !strings.HasSuffix(s, "'") {
			return nil, fmt.Errorf("unclosed YAML scalar")
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if strings.ContainsAny(s, "{}[]&*!|>`)\r\t") || strings.Contains(s, " #") || strings.HasPrefix(s, "#") || strings.Contains(s, ": ") || strings.HasSuffix(s, ":") {
		return nil, fmt.Errorf("unsupported YAML scalar: use quoted strings")
	}
	if n, e := strconv.Atoi(s); e == nil {
		return n, nil
	}
	return s, nil
}

func putYAMLField(dst map[string]any, line string) error {
	i := strings.Index(line, ":")
	if i < 1 {
		return fmt.Errorf("expected key: value")
	}
	key := strings.TrimSpace(line[:i])
	val := strings.TrimSpace(line[i+1:])
	if key == "" || strings.ContainsAny(key, " \t") {
		return fmt.Errorf("invalid YAML key")
	}
	if _, exists := dst[key]; exists {
		return fmt.Errorf("duplicate YAML key %q", key)
	}
	v, err := yamlScalar(val)
	if err != nil {
		return err
	}
	dst[key] = v
	return nil
}

// The format is intentionally limited to v1's root scalar keys and steps list.
func parseReviewedWorkflowYAML(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("invalid UTF-8 YAML")
	}
	root := map[string]any{}
	steps := []any{}
	inSteps := false
	var current map[string]any
	for lineNo, raw := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if strings.Contains(raw, "\t") {
			return nil, fmt.Errorf("line %d: tabs not supported", lineNo+1)
		}
		spaces := len(raw) - len(strings.TrimLeft(raw, " "))
		line := strings.TrimSpace(raw)
		switch {
		case spaces == 0 && line == "steps:":
			if inSteps {
				return nil, fmt.Errorf("line %d: duplicate steps", lineNo+1)
			}
			inSteps = true
		case spaces == 0 && !inSteps:
			if err := putYAMLField(root, line); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
		case spaces == 2 && inSteps && strings.HasPrefix(line, "- "):
			current = map[string]any{}
			steps = append(steps, current)
			if err := putYAMLField(current, strings.TrimPrefix(line, "- ")); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
		case spaces == 4 && inSteps && current != nil:
			if err := putYAMLField(current, line); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
		default:
			return nil, fmt.Errorf("line %d: unsupported YAML structure", lineNo+1)
		}
	}
	if !inSteps || len(steps) == 0 {
		return nil, fmt.Errorf("YAML steps missing")
	}
	root["steps"] = steps
	return root, nil
}

// Reject unknown fields in both JSON and YAML, including nested workflow steps.
func decodeStrictWorkflow(data []byte) (ReviewedWorkflow, error) {
	var out ReviewedWorkflow
	if err := checkWorkflowKeys(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return out, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return out, fmt.Errorf("trailing data after workflow")
		}
		return out, err
	}
	return out, nil
}

// Reject ambiguous keys before encoding/json can overwrite earlier values.
func checkWorkflowKeys(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("workflow nesting exceeds 16")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid workflow key")
			}
			folded := strings.ToLower(name)
			if seen[folded] {
				return fmt.Errorf("duplicate workflow key %q", name)
			}
			seen[folded] = true
		}
		if err := checkWorkflowKeys(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}
