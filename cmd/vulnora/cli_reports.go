package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
)

// cliPreviewReport summarizes only user-facing finding metadata. Never print
// raw evidence, cookies, request bodies, response bodies, or unknown JSON keys.
func cliPreviewReport(out io.Writer, path string) error {
	if strings.ToLower(strings.TrimSpace(path)) == "" || !strings.HasSuffix(strings.ToLower(path), ".json") {
		return fmt.Errorf("select an existing JSON report")
	}
	file, err := os.Open(path)
	if err != nil { return err }
	defer file.Close()
	info, err := file.Stat()
	if err != nil { return err }
	if !info.Mode().IsRegular() || info.Size() > 16*1024*1024 {
		return fmt.Errorf("report must be a regular JSON file no larger than 16 MiB")
	}
	var root map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(file, 16*1024*1024+1)).Decode(&root); err != nil {
		return fmt.Errorf("invalid report JSON: %w", err)
	}
	if root == nil { return fmt.Errorf("JSON report must be an object") }
	var findings []map[string]json.RawMessage
	var observations []json.RawMessage
	_ = json.Unmarshal(root["findings"], &findings)
	_ = json.Unmarshal(root["observations"], &observations)
	fmt.Fprintf(out, "Saved report: %s\n", path)
	fmt.Fprintf(out, "Findings: %d | Observations: %d\n", len(findings), len(observations))
	if len(findings) == 0 {
		fmt.Fprintln(out, "No findings recorded in the top-level findings array.")
	}
	limit := len(findings)
	if limit > 25 { limit = 25 }
	for _, finding := range findings[:limit] {
		metadata := func(keys ...string) string {
			for _, key := range keys {
				var v string
				if err := json.Unmarshal(finding[key], &v); err == nil && v != "" {
					return cliCleanText(v)
				}
			}
			return "-"
		}
		fmt.Fprintf(out, "  %s | severity=%s | CWE=%s | OWASP=%s\n",
			metadata("title","name"),metadata("severity"),metadata("cwe","cwe_id"),metadata("owasp","owasp_category"))
	}
	if len(findings) > limit {fmt.Fprintf(out,"  ... %d more findings (open the saved HTML report for details)\n",len(findings)-limit)}
	fmt.Fprintln(out, "Offline metadata preview only; no target requests or raw evidence displayed.")
	return nil
}

func cliCleanText(text string) string {
	var b strings.Builder
	for _,r := range text {
		if unicode.IsControl(r) { continue }
		b.WriteRune(r)
		if b.Len() >= 120 { break }
	}
	return b.String()
}
