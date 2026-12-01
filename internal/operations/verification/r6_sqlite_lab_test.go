package verification

import (
    "context"
    "testing"

    "github.com/thackme/vulnora/internal/operations/contract"
)

func TestR6SQLiteOperatorRequiresScannerOwnedAuthorization(t *testing.T) {
    _, err := R6SQLiteLab(contract.Step{Use: "verify.r6_sqlite_lab", SaveAs: "verified"}, nil, nil, context.Background())
    if err == nil {
        t.Fatal("R6 operator executed without scanner-owned authorization and budgets")
    }
}
