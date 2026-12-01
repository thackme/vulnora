package httpops

import (
	"context"
	"fmt"
	"github.com/thackme/vulnora/internal/operations/contract"
)

func Get(s contract.Step, values map[string]any, fetch contract.Fetch, ctx context.Context) (any, error) {
	path := s.Path
	if s.Input != "" {
		u, ok := values[s.Input].(string)
		if !ok {
			return nil, fmt.Errorf("%s is not a URL", s.Input)
		}
		path = u
	}
	return fetch(ctx, path)
}
