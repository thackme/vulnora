package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/branchreview"
	"github.com/YOUR_USERNAME/php-assessment/internal/inputinventory"
	"os"
)

func load(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}
func run() error {
	planPath := flag.String("plan", "", "reviewed candidate_workflow.json")
	resultPath := flag.String("result", "", "existing authorized workflow result JSON")
	outPath := flag.String("output", "branch-review-v09937.json", "offline review output JSON")
	flag.Parse()
	if *planPath == "" || *resultPath == "" {
		return fmt.Errorf("-plan and -result required")
	}
	var plan inputinventory.ReviewedWorkflow
	var result inputinventory.WorkflowExecution
	if err := load(*planPath, &plan); err != nil {
		return fmt.Errorf("plan: %w", err)
	}
	if err := load(*resultPath, &result); err != nil {
		return fmt.Errorf("result: %w", err)
	}
	review, err := branchreview.Evaluate(plan, result)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(review, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(*outPath, append(b, '\n'), 0600); err != nil {
		return err
	}
	fmt.Printf("Offline branch review: %d steps | %s (no HTTP requests)\n", len(review.Decisions), *outPath)
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
