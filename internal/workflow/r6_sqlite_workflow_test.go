package workflow

import (
    "path/filepath"
    "testing"
)

// The installed R6 definition must be discovered with the standard catalog.
// Confirmation cannot be created by editing YAML/JSON to contain custom SQL.
func TestR6SQLiteDeclarativeDiscoveryAndContract(t *testing.T) {
    defs, err := Load(filepath.Join("..", "..", "workflows"), DefaultRegistry())
    if err != nil { t.Fatal(err) }
    found := false
    for _, d := range defs {
        if d.ID != "r6-bounded-sqlite-lab" { continue }
        found = true
        if len(d.Steps) != 1 || d.Steps[0].Use != "verify.r6_sqlite_lab" {
            t.Fatalf("R6 must select the bounded registered operator: %+v", d.Steps)
        }
        invalid := d
        invalid.Steps = append([]Step(nil), d.Steps...)
        invalid.Steps[0].Path = "http://example.com/arbitrary"
        if err := invalid.Validate(DefaultRegistry()); err == nil {
            t.Fatal("R6 accepted arbitrary request URL in workflow definition")
        }
        invalid = d
        invalid.Steps = append([]Step(nil), d.Steps...)
        invalid.Steps[0].Value = "1 UNION SELECT secret"
        if err := invalid.Validate(DefaultRegistry()); err == nil {
            t.Fatal("R6 accepted injected SQL payload in workflow definition")
        }
    }
    if !found { t.Fatal("installed R6 bounded SQLite workflow not discovered") }
}
