package inputinventory

import (
	"bytes"
	"html"
	"strings"
)

// ReflectionAnalysis records bounded, non-executable observations. These
// observations are not a vulnerability assessment and never establish XSS.
type ReflectionAnalysis struct {
	Outcome        string              `json:"outcome"`
	LiteralMatches int                 `json:"literal_matches"`
	EncodedMatches int                 `json:"html_encoded_matches"`
	Contexts       []ReflectionContext `json:"contexts,omitempty"`
	Truncated      bool                `json:"truncated,omitempty"`
	Note           string              `json:"note"`
}
type ReflectionContext struct {
	Context string `json:"context"`
	Count   int    `json:"count"`
}

func isHTMLContentType(ct string) bool {
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	return mt == "text/html" || mt == "application/xhtml+xml"
}

const maxReflectionMatches = 32

func analyzeHTMLReflection(body []byte, value string) ReflectionAnalysis {
	result := ReflectionAnalysis{Outcome: "not_reflected", Note: "Lexical HTML location only. Reflection, output encoding and context do not establish XSS; no JavaScript executes."}
	if value == "" {
		result.Outcome = "not_assessed"
		return result
	}
	// Work with byte locations to avoid duplicating response content in the report.
	literal := []byte(value)
	encoded := []byte(html.EscapeString(value))
	counts := map[string]int{}
	found := 0
	for offset := 0; offset < len(body); {
		idx := bytes.Index(body[offset:], literal)
		if idx < 0 {
			break
		}
		pos := offset + idx
		result.LiteralMatches++
		if found < maxReflectionMatches {
			counts[htmlLexicalContext(body, pos)]++
			found++
		} else {
			result.Truncated = true
		}
		offset = pos + len(literal)
	}
	if !bytes.Equal(encoded, literal) {
		for offset := 0; offset < len(body); {
			idx := bytes.Index(body[offset:], encoded)
			if idx < 0 {
				break
			}
			result.EncodedMatches++
			if found < maxReflectionMatches {
				counts["html_encoded"]++
				found++
			} else {
				result.Truncated = true
			}
			offset += idx + len(encoded)
		}
	}
	for _, label := range []string{"html_text", "html_attribute", "script_content", "style_content", "html_comment", "html_tag_or_ambiguous", "html_encoded"} {
		if counts[label] > 0 {
			result.Contexts = append(result.Contexts, ReflectionContext{Context: label, Count: counts[label]})
		}
	}
	if result.LiteralMatches > 0 || result.EncodedMatches > 0 {
		result.Outcome = "reflection_observed"
	}
	return result
}

// htmlLexicalContext is intentionally conservative. This is not a full HTML5
// parser; malformed markup or unusual script/template constructs can be ambiguous.
func htmlLexicalContext(b []byte, pos int) string {
	state := "text"
	tagName := ""
	quote := byte(0)
	for i := 0; i < pos; i++ {
		switch state {
		case "comment":
			if bytes.HasPrefix(b[i:], []byte("-->")) {
				state = "text"
				i += 2
			}
		case "script", "style":
			closing := "</" + state
			if hasASCIIPrefixFold(b[i:], closing) {
				state = "tag"
				tagName = "/" + state
				i += len(closing) - 1
			}
		case "tag":
			if quote != 0 {
				if b[i] == quote {
					quote = 0
				}
			} else if b[i] == '\'' || b[i] == '"' {
				quote = b[i]
			} else if b[i] == '>' {
				if tagName == "script" {
					state = "script"
				} else if tagName == "style" {
					state = "style"
				} else {
					state = "text"
				}
			}
		case "text":
			if bytes.HasPrefix(b[i:], []byte("<!--")) {
				state = "comment"
				i += 3
				continue
			}
			if b[i] == '<' {
				state = "tag"
				tagName = ""
				j := i + 1
				for j < len(b) && j < pos && (isTagChar(b[j]) || (j == i+1 && b[j] == '/')) {
					tagName += string(b[j])
					j++
				}
				tagName = strings.ToLower(tagName)
			}
		}
	}
	switch state {
	case "comment":
		return "html_comment"
	case "script":
		return "script_content"
	case "style":
		return "style_content"
	case "tag":
		if quote != 0 {
			return "html_attribute"
		}
		return "html_tag_or_ambiguous"
	default:
		return "html_text"
	}
}
func isTagChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == ':'
}
func hasASCIIPrefixFold(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && strings.EqualFold(string(b[:len(prefix)]), prefix)
}
