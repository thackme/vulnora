package inputinventory

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// OperationRequest is the reviewed, operator-approved input for a deterministic
// Go operation. It is never created by or trusted from an unreviewed workflow.
type OperationRequest struct {
	Operation    string
	FormID       string
	Baseline     string
	Changed      string
	AuthorizeLab bool
	Active       bool
	Timeout      time.Duration
}

// OperationExecutor contains one bounded deterministic assessment operation.
// The dispatcher enforces template binding and operator approval before calling it.
type OperationExecutor interface {
	Execute(context.Context, TemplateBundle, OperationRequest) (GETAssessment, error)
}

type OperationFunc func(context.Context, TemplateBundle, OperationRequest) (GETAssessment, error)

func (f OperationFunc) Execute(ctx context.Context, b TemplateBundle, r OperationRequest) (GETAssessment, error) {
	return f(ctx, b, r)
}

// OperationRegistry is intentionally explicit: an unknown workflow operation
// cannot cause arbitrary HTTP traffic or code execution.
type OperationRegistry struct {
	mu      sync.RWMutex
	entries map[string]OperationExecutor
}

func NewOperationRegistry() *OperationRegistry {
	return &OperationRegistry{entries: make(map[string]OperationExecutor)}
}
func (r *OperationRegistry) Register(name string, executor OperationExecutor) error {
	if name == "" || strings.TrimSpace(name) != name || executor == nil {
		return fmt.Errorf("invalid operation registration")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[name]; exists {
		return fmt.Errorf("duplicate operation registration: %s", name)
	}
	r.entries[name] = executor
	return nil
}
func (r *OperationRegistry) Execute(ctx context.Context, b TemplateBundle, req OperationRequest) (GETAssessment, error) {
	// Nothing may run without explicit approval, including custom plugins.
	if !req.AuthorizeLab || !req.Active {
		return GETAssessment{}, fmt.Errorf("both -authorize-lab and -active are required")
	}
	if req.Timeout <= 0 || req.Timeout > 15*time.Second {
		return GETAssessment{}, fmt.Errorf("timeout must be between 0 and 15s")
	}
	if err := ValidateTemplates(b); err != nil {
		return GETAssessment{}, err
	}
	if !privateLiteral(b.Target) {
		return GETAssessment{}, fmt.Errorf("private literal-IP target required")
	}
	if req.FormID == "" {
		return GETAssessment{}, fmt.Errorf("exact form-id required")
	}
	var selected *RequestTemplate
	for i := range b.Templates {
		if b.Templates[i].FormID == req.FormID {
			if selected != nil {
				return GETAssessment{}, fmt.Errorf("ambiguous form identity")
			}
			selected = &b.Templates[i]
		}
	}
	if selected == nil {
		return GETAssessment{}, fmt.Errorf("selected form ID not present")
	}
	if selected.Decision != "candidate_unverified" || selected.Method != "GET" || selected.Operation != req.Operation || selected.SourcePage == "" {
		return GETAssessment{}, fmt.Errorf("operation not approved by reviewed GET template binding")
	}
	r.mu.RLock()
	executor, exists := r.entries[req.Operation]
	r.mu.RUnlock()
	if !exists {
		return GETAssessment{}, fmt.Errorf("unregistered operation: %s", req.Operation)
	}
	return executor.Execute(ctx, b, req)
}

func defaultOperationRegistry() *OperationRegistry {
	registry := NewOperationRegistry()
	if err := registry.Register("response.compare", OperationFunc(func(ctx context.Context, b TemplateBundle, req OperationRequest) (GETAssessment, error) {
		return executeGETCompareBounded(ctx, b, req.FormID, req.Baseline, req.Changed, req.AuthorizeLab, req.Active, req.Timeout)
	})); err != nil {
		panic(err)
	}
	if err := registry.Register("response.header_observe", OperationFunc(executeGETHeaderObservation)); err != nil {
		panic(err)
	}
	return registry
}

// ExecuteRegisteredOperation dispatches a named reviewed operation through the
// same registry used by the legacy comparison command.
func ExecuteRegisteredOperation(ctx context.Context, b TemplateBundle, req OperationRequest) (GETAssessment, error) {
	return defaultOperationRegistry().Execute(ctx, b, req)
}
