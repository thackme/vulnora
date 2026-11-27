// Package php contains PHP-specific response analysis operations.
package php

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"regexp"
)

var errRX = regexp.MustCompile(`(?i)(warning|fatal error|parse error|notice):\s+.{0,80}\s+in\s+.{1,200}\s+on line\s+[0-9]+`)
var versionRX = regexp.MustCompile(`(?i)\bPHP/[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][a-zA-Z0-9._-]+)?`)

func Register(reg contract.Registry) {
	reg["php.error_detect"] = ErrorDetect
	reg["php.version_disclosed"] = VersionDisclosed
	reg["php.info_page_detect"] = InfoPageDetect
}
