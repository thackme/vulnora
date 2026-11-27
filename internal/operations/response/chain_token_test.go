package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestChainTokenExtractionChecksBaseline(t *testing.T) {
	step := contract.Step{Input: "probe", Baseline: "baseline"}
	base := contract.Response{URL: "http://127.0.0.1:8080/chain/read-vulnerable.php", Status: 200, Body: "VULNORA_CHAIN_DEFAULT", Headers: http.Header{}}
	probe := contract.Response{URL: "http://127.0.0.1:8080/chain/read-vulnerable.php?page=..%2F..%2Fchain-private%2Fchain-key.txt", Status: 200, Body: "VULNORA_CHAIN_KEY:7e41c8a294d05b6f12e30a9c"}
	values := map[string]any{"baseline": base, "probe": probe}
	v, err := ChainTokenExtract(step, values, nil, context.Background())
	if err != nil || !v.(contract.ChainToken).Verified {
		t.Fatalf("should verify controlled token %v: %v", v, err)
	}
	base.Body = probe.Body
	values["baseline"] = base
	v, err = ChainTokenExtract(step, values, nil, context.Background())
	if err != nil || v.(contract.ChainToken).Verified {
		t.Fatalf("baseline token must invalidate proof: %v %v", v, err)
	}
}
