// Standalone offline R2 boundary correlator. Does not execute Docker or PHP.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type ScanResult struct {
	ValidRun       bool   `json:"valid_run"`
	PHPVersion     string `json:"php_version"`
	SameWorker     bool   `json:"same_worker"`
	RequestsPassed bool   `json:"requests_passed"`
	NativeUAF      string `json:"native_uaf_evidence"`
	ASANReports    int    `json:"asan_report_count"`
}
type Event struct {
	Name               string
	PID                string
	Retained, Poisoned bool
}
type Result struct {
	Status                                          string            `json:"status"`
	AffectedValid                                   bool              `json:"affected_valid"`
	FixedValid                                      bool              `json:"fixed_valid"`
	AffectedSameWorker                              bool              `json:"affected_same_worker"`
	AffectedShutdownEnteredWithRetainedPointer      bool              `json:"affected_shutdown_entered_with_retained_pointer"`
	AffectedProducerCleanupSkippedBeforeNextRequest bool              `json:"affected_producer_cleanup_skipped_before_next_request"`
	AffectedConsumerStartedWithRetainedPointer      bool              `json:"affected_consumer_started_with_retained_pointer"`
	AffectedConsumerReleasedAndClearedPointer       bool              `json:"affected_consumer_released_and_cleared_pointer"`
	FixedWorkerReplaced                             bool              `json:"fixed_worker_replaced"`
	FixedConsumerClearedAfterInitialization         bool              `json:"fixed_consumer_cleared_after_initialization"`
	NativeUAF                                       string            `json:"native_uaf_evidence"`
	BroaderExploitability                           string            `json:"broader_exploitability"`
	Limitations                                     []string          `json:"limitations"`
	EvidenceSHA256                                  map[string]string `json:"evidence_sha256"`
}

var eventPattern = regexp.MustCompile(`^R2_NATIVE_LIFETIME event=([a-z_]+) pid=(\d+) retained=([01]) poisoned=([01])$`)
var initPattern = regexp.MustCompile(`^R2_NATIVE_RINIT phase=(before|after) pid=(\d+) retained=([01]) poisoned=([01])$`)
var requestPattern = regexp.MustCompile(`^(IDENTITY|PRODUCER|CONSUMER) \{"ok":true,"response":"(?:worker|producer_worker|consumer_worker)=(\d+)","reason":""\}$`)

func read(base, rel string, hashes map[string]string) ([]byte, error) {
	p := filepath.Join(base, filepath.FromSlash(rel))
	b, e := os.ReadFile(p)
	if e != nil {
		return nil, fmt.Errorf("read %s: %w", p, e)
	}
	sum := sha256.Sum256(b)
	hashes[filepath.Base(base)+"/"+rel] = hex.EncodeToString(sum[:])
	return b, nil
}
func scan(base, version string, hashes map[string]string) (ScanResult, []Event, []string, map[string]string, error) {
	var s ScanResult
	b, e := read(base, "r2-direct-result.json", hashes)
	if e != nil {
		return s, nil, nil, nil, e
	}
	if e = json.Unmarshal(b, &s); e != nil {
		return s, nil, nil, nil, e
	}
	if s.PHPVersion != version || !s.ValidRun || !s.RequestsPassed || s.ASANReports != 0 {
		return s, nil, nil, nil, fmt.Errorf("%s is not a valid, complete, zero-ASan-report %s baseline", base, version)
	}
	b, e = read(base, "artifacts/requests.txt", hashes)
	if e != nil {
		return s, nil, nil, nil, e
	}
	req := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		m := requestPattern.FindStringSubmatch(line)
		if m != nil {
			req[m[1]] = m[2]
		}
	}
	if len(req) != 3 || req["IDENTITY"] != req["PRODUCER"] {
		return s, nil, nil, nil, fmt.Errorf("%s request PID evidence incomplete", base)
	}
	b, e = read(base, "artifacts/sessions/native-state.log", hashes)
	if e != nil {
		return s, nil, nil, nil, e
	}
	inits := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		if initPattern.MatchString(line) {
			inits = append(inits, line)
		}
	}
	if len(inits) != 6 {
		return s, nil, nil, nil, fmt.Errorf("%s expected exactly six initialization markers, got %d", base, len(inits))
	}
	b, e = read(base, "artifacts/sessions/lifecycle.log", hashes)
	if e != nil {
		return s, nil, nil, nil, e
	}
	lifecycle := string(b)
	if !strings.Contains(lifecycle, "producer_shutdown_callback") || !strings.Contains(lifecycle, "stream_close_enter") {
		return s, nil, nil, nil, fmt.Errorf("%s producer lifecycle callbacks absent", base)
	}
	return s, nil, inits, req, nil
}
func main() {
	affected := flag.String("affected", "evidence/r2-lifetime-8.3.36", "existing affected lifetime evidence directory")
	fixed := flag.String("fixed", "evidence/r2-state-compare-8.3.37", "existing fixed comparison evidence directory")
	out := flag.String("output", "evidence/r2-shutdown-boundary-audit.json", "output evidence JSON")
	flag.Parse()
	r := Result{Status: "inconclusive", NativeUAF: "not_established", BroaderExploitability: "not_established", EvidenceSHA256: map[string]string{}, Limitations: []string{"Session pointer retention and skipped cleanup do not establish use-after-free or code execution.", "No new PHP or network request was executed; conclusions are limited to existing traces."}}
	a, _, ai, ar, e := scan(*affected, "8.3.36", r.EvidenceSHA256)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	f, _, fi, fr, e := scan(*fixed, "8.3.37", r.EvidenceSHA256)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	r.AffectedValid = true
	r.FixedValid = true
	r.AffectedSameWorker = a.SameWorker && ar["IDENTITY"] == ar["CONSUMER"]
	r.FixedWorkerReplaced = !f.SameWorker && fr["IDENTITY"] != fr["CONSUMER"]
	// Fixed version must start consumer with cleared state; do not require same PID.
	lastFixed := initPattern.FindStringSubmatch(fi[5])
	r.FixedConsumerClearedAfterInitialization = lastFixed != nil && lastFixed[1] == "after" && lastFixed[2] == fr["CONSUMER"] && lastFixed[3] == "0"
	lastAffected := initPattern.FindStringSubmatch(ai[4])
	r.AffectedConsumerStartedWithRetainedPointer = lastAffected != nil && lastAffected[1] == "before" && lastAffected[2] == ar["CONSUMER"] && lastAffected[3] == "1"
	b, e := read(*affected, "artifacts/sessions/native-lifetime.log", r.EvidenceSHA256)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	events := []Event{}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		m := eventPattern.FindStringSubmatch(line)
		if m != nil {
			events = append(events, Event{m[1], m[2], m[3] == "1", m[4] == "1"})
		}
	}
	// Identify the last pre-consumer shutdown with retained state and same worker.
	// Reject a completed rshutdown cleanup; verify next consumer RINIT retains it.
	consumerRinit := -1
	for i := range events {
		if events[i].Name == "rinit_begin" && events[i].PID == ar["CONSUMER"] && events[i].Retained {
			consumerRinit = i
		}
	}
	shutdown := -1
	for i := 0; i < consumerRinit; i++ {
		if events[i].Name == "rshutdown_enter" && events[i].PID == ar["PRODUCER"] && events[i].Retained {
			shutdown = i
		}
	}
	r.AffectedShutdownEnteredWithRetainedPointer = shutdown >= 0
	if shutdown >= 0 && consumerRinit > shutdown {
		skipped := true
		for _, ev := range events[shutdown+1 : consumerRinit] {
			if ev.Name == "rshutdown_before_cleanup" || ev.Name == "rshutdown_after_cleanup" || ev.Name == "before_release" || ev.Name == "after_pointer_clear" {
				skipped = false
			}
		}
		r.AffectedProducerCleanupSkippedBeforeNextRequest = skipped
	}
	// Scope ordinary cleanup to consumer startup, before its first rshutdown.
	if consumerRinit >= 0 {
		sawBefore, sawAfter, sawClear := false, false, false
		for i := consumerRinit + 1; i < len(events); i++ {
			ev := events[i]
			if ev.Name == "rshutdown_enter" {
				break
			}
			if ev.PID != ar["CONSUMER"] {
				continue
			}
			switch ev.Name {
			case "before_release":
				sawBefore = ev.Retained && !ev.Poisoned
			case "after_release":
				sawAfter = ev.Retained
			case "after_pointer_clear":
				sawClear = !ev.Retained
			}
		}
		r.AffectedConsumerReleasedAndClearedPointer = sawBefore && sawAfter && sawClear
	}
	if r.AffectedSameWorker && r.AffectedShutdownEnteredWithRetainedPointer && r.AffectedProducerCleanupSkippedBeforeNextRequest && r.AffectedConsumerStartedWithRetainedPointer && r.AffectedConsumerReleasedAndClearedPointer && r.FixedWorkerReplaced && r.FixedConsumerClearedAfterInitialization {
		r.Status = "interrupted_shutdown_cleanup_bypass_correlated_no_uaf_proven"
	}
	// Intentionally do not classify normal post-release poisoning as invalid access.
	payload, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		panic(e)
	}
	if e = os.MkdirAll(filepath.Dir(*out), 0755); e != nil {
		panic(e)
	}
	if e = os.WriteFile(*out, append(payload, '\n'), 0644); e != nil {
		panic(e)
	}
	fmt.Println(string(payload))
	if r.Status == "inconclusive" {
		os.Exit(2)
	}
}
