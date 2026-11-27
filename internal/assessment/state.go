// Package assessment records verified capabilities granted during a single scan.
// It never imports capabilities from potential findings or earlier scan reports.
package assessment

import (
	"sort"
	"strings"
)

type Capability struct {
	Name               string   `json:"name"`
	SourceWorkflow     string   `json:"source_workflow"`
	SourceURL          string   `json:"source_url"`
	Parameter          string   `json:"parameter,omitempty"`
	EvidenceOperations []string `json:"evidence_operations"`
}

type State struct{ granted map[string]Capability }

func New() *State { return &State{granted: make(map[string]Capability)} }

// Grant requires a confirmed outcome and at least one successful verification
// operation. A capability proves only what its granting workflow established.
func (s *State) Grant(c Capability, status string) bool {
	if s == nil || c.Name == "" || c.SourceWorkflow == "" || c.SourceURL == "" || status != "confirmed" || len(c.EvidenceOperations) == 0 {
		return false
	}
	hasVerification := false
	for _, operation := range c.EvidenceOperations {
		if strings.HasPrefix(operation, "verify.") {
			hasVerification = true
		}
	}
	if !hasVerification {
		return false
	}
	if s.granted == nil {
		s.granted = make(map[string]Capability)
	}
	if _, exists := s.granted[c.Name]; exists {
		return false
	}
	s.granted[c.Name] = c
	return true
}

func (s *State) Has(name string) bool {
	if s == nil {
		return false
	}
	_, ok := s.granted[name]
	return ok
}

func (s *State) Missing(requirement string) []string {
	if requirement == "" || s.Has(requirement) {
		return nil
	}
	return []string{requirement}
}

func (s *State) Capabilities() []Capability {
	if s == nil {
		return nil
	}
	out := make([]Capability, 0, len(s.granted))
	for _, c := range s.granted {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return strings.Compare(out[i].Name, out[j].Name) < 0 })
	return out
}
