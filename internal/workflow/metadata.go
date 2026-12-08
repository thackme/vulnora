package workflow

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/thackme/vulnora/internal/jsoninput"
	"net/url"
	"regexp"
	"strings"
)

var (
	cweMeta   = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	areaMeta  = regexp.MustCompile(`^R[1-9]\b`)
	tagMeta   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
	printable = regexp.MustCompile(`^[\x20-\x7e]*$`)
)

// expressionMatcher lists operations whose boolean results may be combined
// in a confirmed_when expression. Specialised verifiers keep their own
// single-name contracts and cannot be mixed into expressions.
var expressionMatcher = map[string]bool{
	"response.body_contains": true, "response.body_not_contains": true,
	"response.header_contains": true, "response.header_exists": true,
	"response.status_is": true, "response.content_type_is": true,
	"response.body_regex": true, "response.header_regex": true,
	"response.body_contains_any": true, "response.body_contains_all": true,
	"response.status_in": true, "response.cookie_secure": true, "response.cookie_httponly": true,
	"php.error_detect": true, "php.version_disclosed": true, "php.info_page_detect": true,
}

func (d Definition) validateMetadata() error {
	if d.CWE != "" && !cweMeta.MatchString(d.CWE) {
		return errors.New("cwe must look like CWE-89")
	}
	if d.Area != "" && (!areaMeta.MatchString(d.Area) || len(d.Area) > 64 || !printable.MatchString(d.Area)) {
		return errors.New("area must start with R1-R9, e.g. \"R9 Configuration exposure\"")
	}
	if len(d.OWASP) > 80 || !printable.MatchString(d.OWASP) {
		return errors.New("owasp must be printable and at most 80 characters")
	}
	if d.Kind == "observation" && d.CWE != "" {
		return errors.New("observation cannot declare a CWE; use kind vulnerability with status potential")
	}
	for _, ref := range strings.Split(d.References, ",") {
		if ref = strings.TrimSpace(ref); ref == "" {
			continue
		}
		u, err := url.Parse(ref)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("references must be comma-separated http(s) URLs")
		}
	}
	for _, t := range strings.Split(d.Tags, ",") {
		if t = strings.TrimSpace(t); t != "" && !tagMeta.MatchString(t) {
			return errors.New("tags must be lowercase words separated by commas")
		}
	}
	return nil
}

// LoadFile parses and validates a single workflow definition file.
func LoadFile(path string, reg Registry) (Definition, error) {
	var d Definition
	info, err := os.Lstat(path)
	if err != nil {
		return d, err
	}
	if !info.Mode().IsRegular() {
		return d, fmt.Errorf("%s: workflow definition must be a regular file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return d, err
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		err = jsoninput.Unmarshal(b, &d)
	case ".yaml", ".yml":
		err = parseYAML(b, &d)
	default:
		return d, fmt.Errorf("%s: expected .yaml, .yml or .json", path)
	}
	if err != nil {
		return d, fmt.Errorf("%s: %w", path, err)
	}
	if err := d.Validate(reg); err != nil {
		return d, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}
