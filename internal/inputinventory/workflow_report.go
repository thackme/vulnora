package inputinventory

import "encoding/json"

// MarshalJSON keeps operation-specific evidence separate. A header observation
// must not imply that response comparison or HTML reflection was attempted.
func (a GETAssessment) MarshalJSON() ([]byte, error) {
	type assessmentAlias GETAssessment
	raw, err := json.Marshal(assessmentAlias(a))
	if err != nil {
		return nil, err
	}
	if a.Operation != "response.header_observe" {
		return raw, nil
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	for _, key := range []string{"baseline_stable", "normalized_content_changed", "baseline_input_reflected", "changed_input_reflected", "status_changed", "content_changed", "reflection"} {
		delete(value, key)
	}
	return json.Marshal(value)
}
