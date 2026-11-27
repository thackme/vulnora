package httpops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
)

// ChainTokenBind passes an in-memory token from a verified lab file read to a
// distinct SQL endpoint. No secret is embedded in a workflow or persisted.
func ChainTokenBind(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	base, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, errors.New("chain SQL base response absent")
	}
	token, ok := values[s.Baseline].(contract.ChainToken)
	if !ok {
		return nil, errors.New("chain extracted token absent")
	}
	u, err := url.Parse(base.URL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || (u.Path != "/chain/sql-vulnerable.php" && u.Path != "/chain/sql-secure.php") {
		return nil, errors.New("chain SQL binding restricted to localhost fixtures")
	}
	q := u.Query()
	if token.Verified {
		q.Set("gate", token.Value)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
