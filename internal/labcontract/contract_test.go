package labcontract

import (
    "bytes"
    "os"
    "path/filepath"
    "testing"
)

func TestEmbeddedSourceMatchesControlledLab(t *testing.T) {
    fixtures := map[string]string{
        "r6-vulnerable.txt": "sql-vulnerable.php",
        "r6-secure.txt": "sql-secure.php",
        "r7-vulnerable.txt": "r7-docroot-vulnerable.php",
        "r7-secure.txt": "r7-docroot-secure.php",
    }
    for embedded, source := range fixtures {
        t.Run(embedded, func(t *testing.T) {
            got, err := Read(embedded)
            if err != nil { t.Fatal(err) }
            want, err := os.ReadFile(filepath.Join("..", "testfixtures", "assessment-lab", source))
            if err != nil { t.Fatal(err) }
            if !bytes.Equal(got, want) {
                t.Fatalf("%s differs from %s; update the immutable embedded snapshot when the lab contract changes", embedded, source)
            }
        })
    }
    if _, err := Read("../r6-vulnerable.txt"); err == nil {
        t.Fatal("embedded lab source accepted unapproved path")
    }
}
