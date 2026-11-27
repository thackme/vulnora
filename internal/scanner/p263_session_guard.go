package scanner

import (
	"net/url"
	"strings"
)

// Prevent passive crawling from terminating authenticated sessions.
// Explicitly authorized session lifecycle workflows remain separate.
func sessionTerminatingURL(u *url.URL) bool {
	if u == nil {
		return true
	}

	path := strings.ToLower(u.Path)

	for _, segment := range strings.Split(path, "/") {
		for _, term := range []string{
			"logout",
			"log-out",
			"log_out",
			"logoff",
			"signout",
			"sign-out",
			"sign_out",
			"session_destroy",
			"session-destroy",
			"destroy-session",
			"endsession",
			"end-session",
		} {
			if strings.Contains(segment, term) {
				return true
			}
		}
	}

	return false
}
