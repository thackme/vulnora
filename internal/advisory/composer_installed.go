package advisory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// ReviewComposerInstalled reads local Composer 1 or 2 JSON metadata.
// It does not execute PHP, contact a target, or verify package files.
func ReviewComposerInstalled(path string) ([]ComponentReview, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, fmt.Errorf("Composer installed inventory exceeds size limit")
	}
	type pkg struct {
		Name string `json:"name"`
		Version string `json:"version"`
	}
	var packages []pkg
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty Composer installed inventory")
	}
	switch trimmed[0] {
	case '[':
		err = json.Unmarshal(b, &packages)
	case '{':
		var object struct {
			Packages []pkg `json:"packages"`
		}
		err = json.Unmarshal(b, &object)
		packages = object.Packages
	default:
		return nil, fmt.Errorf("expected Composer installed inventory array or object")
	}
	if err != nil {
		return nil, err
	}
	if packages == nil {
		return nil, fmt.Errorf("missing Composer installed packages array")
	}
	rows := make([]ComponentReview, 0)
	for _, p := range packages {
		if p.Name == "phpunit/phpunit" {
			rows = append(rows, reviewComposerPackage(p.Name, p.Version, "installed_metadata", "composer_installed", b))
		}
	}
	return rows, nil
}
