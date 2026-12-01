// Package labcontract contains immutable source snapshots used to authenticate
// the owned loopback lab without shipping its writable PHP web root.
package labcontract

import (
    "embed"
    "fmt"
)

//go:embed r6-vulnerable.txt r6-secure.txt r7-vulnerable.txt r7-secure.txt
var sources embed.FS

// Read provides the exact trusted PHP source bytes compiled into the scanner.
// It never reads from or writes to the target.
func Read(name string) ([]byte, error) {
    switch name {
    case "r6-vulnerable.txt", "r6-secure.txt", "r7-vulnerable.txt", "r7-secure.txt":
        return sources.ReadFile(name)
    default:
        return nil, fmt.Errorf("unknown embedded PHP source %q", name)
    }
}
