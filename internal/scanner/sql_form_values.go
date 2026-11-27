package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// SQLFormValuesFile is operator-owned, local-only configuration. Sensitive
// values come exclusively from environment variables, never from JSON.
type sqlFormConfigFile struct {
	Forms []sqlFormEntry `json:"forms"`
}
type sqlFormEntry struct {
	Action              string                    `json:"action"`
	Fields              map[string]sqlFieldSource `json:"fields"`
	BaselineContains    string                    `json:"baseline_contains,omitempty"`
	BaselineNotContains string                    `json:"baseline_not_contains,omitempty"`
	TestParameter       string                    `json:"test_parameter,omitempty"`
	BaselineValue       string                    `json:"baseline_value,omitempty"`
	Method              string                    `json:"method,omitempty"`
	PostReadOnly        bool                      `json:"post_read_only,omitempty"`
	SQLControlStyle     string                    `json:"sql_control_style,omitempty"`
}
type sqlFieldSource struct {
	Env     string `json:"env,omitempty"`
	Literal string `json:"literal,omitempty"`
}
type sqlBoundForm struct {
	fields        map[string]string
	marker        string
	denyMarker    string
	testParameter string
	baselineValue string
	method        string
	postReadOnly  bool
	controlStyle  string
}

var safeSQLField = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_\-]{0,63}$`)
var safeSQLEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func loadSQLFormValues(path string) (map[string]sqlBoundForm, error) {
	result := map[string]sqlBoundForm{}
	if path == "" {
		return result, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("SQL form values file: %w", err)
	}
	var c sqlFormConfigFile
	if err = json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("invalid SQL form values JSON")
	}
	if len(c.Forms) == 0 || len(c.Forms) > 20 {
		return nil, errors.New("SQL form configuration requires 1-20 forms")
	}
	for _, f := range c.Forms {
		u, e := url.Parse(f.Action)
		if e != nil || u.User != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Fragment != "" {
			return nil, errors.New("SQL form action must be an absolute HTTP(S) URL without credentials or fragments")
		}
		if f.Method != "" && f.Method != "GET" && f.Method != "POST" {
			return nil, errors.New("invalid SQL form method")
		}
		if f.SQLControlStyle != "" && f.SQLControlStyle != "string" && f.SQLControlStyle != "numeric" {
			return nil, errors.New("invalid SQL control style")
		}
		if f.SQLControlStyle == "numeric" && (f.Method != "POST" || !regexp.MustCompile(`^[0-9]{1,12}$`).MatchString(f.BaselineValue)) {
			return nil, errors.New("numeric POST SQL control requires an unsigned numeric baseline")
		}
		if f.Method == "POST" && (!f.PostReadOnly || f.TestParameter == "" || f.BaselineValue == "") {
			return nil, errors.New("POST SQL form requires read-only approval and explicit baseline")
		}
		if f.Method != "POST" && f.PostReadOnly {
			return nil, errors.New("read-only POST approval must be bound to POST method")
		}
		if (f.TestParameter == "") != (f.BaselineValue == "") || (f.TestParameter != "" && (!safeSQLField.MatchString(f.TestParameter) || len(f.BaselineValue) > 64 || strings.ContainsAny(f.BaselineValue, "\x00\r\n"))) {
			return nil, errors.New("invalid SQL test parameter or non-secret baseline value")
		}
		if len(f.Fields) == 0 || len(f.Fields) > 20 {
			return nil, errors.New("SQL form requires 1-20 explicitly configured fields")
		}
		if len(f.BaselineContains) < 3 || len(f.BaselineContains) > 128 || strings.ContainsAny(f.BaselineContains, "\x00\r\n") || len(f.BaselineNotContains) > 128 || strings.ContainsAny(f.BaselineNotContains, "\x00\r\n") {
			return nil, errors.New("SQL baseline marker is invalid")
		}
		k := u.String()
		if _, duplicate := result[k]; duplicate {
			return nil, errors.New("duplicate SQL form action")
		}
		values := map[string]string{}
		for name, source := range f.Fields {
			if !safeSQLField.MatchString(name) || (source.Env == "") == (source.Literal == "") {
				return nil, errors.New("invalid SQL form field source")
			}
			var value string
			if source.Env != "" {
				if !safeSQLEnv.MatchString(source.Env) {
					return nil, errors.New("invalid SQL form environment variable name")
				}
				var present bool
				value, present = os.LookupEnv(source.Env)
				if !present || value == "" {
					return nil, fmt.Errorf("required SQL form environment variable %s is not set", source.Env)
				}
			} else {
				// Literal values are intended for public form controls, never passwords.
				if strings.Contains(strings.ToLower(name), "pass") || strings.Contains(strings.ToLower(name), "secret") || strings.Contains(strings.ToLower(name), "token") {
					return nil, errors.New("sensitive SQL form fields must reference an environment variable")
				}
				value = source.Literal
			}
			if len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") {
				return nil, errors.New("invalid SQL form field value length or characters")
			}
			values[name] = value
		}
		result[k] = sqlBoundForm{fields: values, marker: f.BaselineContains, denyMarker: f.BaselineNotContains, testParameter: f.TestParameter, baselineValue: f.BaselineValue, method: f.Method, postReadOnly: f.PostReadOnly, controlStyle: f.SQLControlStyle}
	}
	return result, nil
}

// Match an exact action and its routing query. Other query parameters (such
// as the selected test input) may be added by the workflow.
func matchedSQLForm(candidate string, forms map[string]sqlBoundForm) (sqlBoundForm, bool) {
	c, err := url.Parse(candidate)
	if err != nil {
		return sqlBoundForm{}, false
	}
	for action, form := range forms {
		a, _ := url.Parse(action)
		if c.Scheme != a.Scheme || !strings.EqualFold(c.Host, a.Host) || c.EscapedPath() != a.EscapedPath() {
			continue
		}
		match := true
		for key, vals := range a.Query() {
			if strings.Join(c.Query()[key], "\x00") != strings.Join(vals, "\x00") {
				match = false
				break
			}
		}
		if match {
			return form, true
		}
	}
	return sqlBoundForm{}, false
}
