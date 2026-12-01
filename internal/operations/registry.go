// Package operations assembles reusable Go operations into a single registry.
package operations

import (
	"github.com/thackme/vulnora/internal/operations/advisoryops"
	"github.com/thackme/vulnora/internal/operations/authops"
	"github.com/thackme/vulnora/internal/operations/contract"
	"github.com/thackme/vulnora/internal/operations/httpops"
	"github.com/thackme/vulnora/internal/operations/php"
	"github.com/thackme/vulnora/internal/operations/response"
	"github.com/thackme/vulnora/internal/operations/verification"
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
