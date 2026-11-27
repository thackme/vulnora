package response

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"regexp"
	"strings"
)

var chainTokenPattern = regexp.MustCompile(`^VULNORA_CHAIN_KEY:([a-f0-9]{24})$`)

func ChainTokenExtract(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, errors.New("chain input response missing")
	}
	baseline, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, errors.New("chain baseline response missing")
	}
	a, err := url.Parse(probe.URL)
	if err != nil {
		return nil, err
	}
	b, err := url.Parse(baseline.URL)
	if err != nil {
		return nil, err
	}
	if a.Hostname() != "127.0.0.1" || a.Scheme != "http" || (a.Path != "/chain/read-vulnerable.php" && a.Path != "/chain/read-secure.php") || a.Path != b.Path || a.Host != b.Host || a.Query().Get("page") != "../../chain-private/chain-key.txt" {
		return nil, errors.New("chain file proof restricted to fixed localhost fixture")
	}
	if baseline.Status != 200 || strings.Contains(baseline.Body, "VULNORA_CHAIN_KEY:") || probe.Status != 200 {
		return contract.ChainToken{}, nil
	}
	m := chainTokenPattern.FindStringSubmatch(strings.TrimSpace(probe.Body))
	if len(m) != 2 {
		return contract.ChainToken{}, nil
	}
	return contract.ChainToken{Value: m[1], Verified: true}, nil
}
