// Package operations assembles reusable Go operations into a single registry.
package operations

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/advisoryops"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/authops"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/httpops"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/php"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/response"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/verification"
)

func DefaultRegistry() contract.Registry {
	reg := make(contract.Registry)
	httpops.Register(reg)
	authops.Register(reg)
	advisoryops.Register(reg)
	response.Register(reg)
	php.Register(reg)
	verification.Register(reg)
	return reg
}
