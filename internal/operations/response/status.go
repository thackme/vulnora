package response

import (
	"context"
	"github.com/thackme/vulnora/internal/operations/contract"
)

func StatusIs(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, e := get(s, v)
	if e != nil {
		return nil, e
	}
	return r.Status == s.Status, nil
}
