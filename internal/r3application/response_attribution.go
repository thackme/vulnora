package r3application

import (
	"html"
	"regexp"
	"strings"
)

const maxAcceptanceContext = 320

var r3NonVisibleMarkup = regexp.MustCompile(`(?is)<!--.*?-->|<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>`)
var r3HTMLTags = regexp.MustCompile(`(?s)<[^>]*>`)

// uploadVisibleText extracts only short-lived response text for assessment.
// It is never written to a report, an exported finding, or a diagnostic log.
func uploadVisibleText(body string) string {
	body = r3NonVisibleMarkup.ReplaceAllString(body, " ")
	body = r3HTMLTags.ReplaceAllString(body, " ")
	return strings.Join(strings.Fields(html.UnescapeString(body)), " ")
}

// responseAcceptance associates an acceptance marker with this exact fresh
// filename, instead of matching two unrelated occurrences anywhere in a page.
// It is still response-only evidence, NOT proof of durable storage/execution.
func responseAcceptance(visible, acceptMarker, filename string, requireFilename bool) bool {
	if acceptMarker == "" {
		return false
	}
	if !requireFilename {
		return strings.Contains(visible, acceptMarker)
	}
	if filename == "" {
		return false
	}
	for pos := 0; pos < len(visible); {
		at := strings.Index(visible[pos:], acceptMarker)
		if at < 0 {
			return false
		}
		endMarker := pos + at + len(acceptMarker)
		endContext := endMarker + maxAcceptanceContext
		if endContext > len(visible) {
			endContext = len(visible)
		}
		if strings.Contains(visible[endMarker:endContext], filename) {
			return true
		}
		pos = endMarker
	}
	return false
}

// attributableRejection uses the successful positive control as a local
// response baseline. Static help text such as "extensions not allowed" that
// is already present in the accepted page is NOT rejection proof for this file.
// If a response cannot be distinguished from the baseline, remain inconclusive.
func attributableRejection(visible, positiveBaseline, rejectionMarker string) bool {
	if rejectionMarker == "" {
		return false
	}
	marker := strings.ToLower(rejectionMarker)
	return strings.Count(strings.ToLower(visible), marker) > strings.Count(strings.ToLower(positiveBaseline), marker)
}

func classifyUploadResponse(response, positiveBaseline, acceptMarker, filename, rejectionMarker string, requireFilename bool) (accepted, rejected bool) {
	current := uploadVisibleText(response)
	reference := uploadVisibleText(positiveBaseline)
	return responseAcceptance(current, acceptMarker, filename, requireFilename), attributableRejection(current, reference, rejectionMarker)
}
