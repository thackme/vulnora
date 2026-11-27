package operations
import "testing"
func TestDefaultRegistryIncludesCGIPrerequisite(t *testing.T) {
 if DefaultRegistry()["verify.cgi_prerequisite"]==nil { t.Fatal("missing CGI prerequisite operator") }
}
