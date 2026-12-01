package response

import (
	"fmt"
	"github.com/thackme/vulnora/internal/operations/contract"
)

func get(s contract.Step, v map[string]any) (contract.Response, error) {
	r, ok := v[s.Input].(contract.Response)
	if !ok {
		return r, fmt.Errorf("%s is not a response", s.Input)
	}
	return r, nil
}
