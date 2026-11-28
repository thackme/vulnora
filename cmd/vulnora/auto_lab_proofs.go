package main

import "strings"

// Automatic source-attested proofs are restricted to exact authorized lab
// fixtures. Other PHP applications use the ordinary installed workflows.
type automaticLabProofOptions struct {
	Target, Scope, Output                                          string
	Active, Authorized                                             bool
	MaxRequests, MaxActive                                         int
	Cookie, SessionCookieEnv, AuthContexts, SessionVerifyURL       string
	MutillidaeUserEnv, MutillidaePasswordEnv, Profile, WorkflowIDs string
	R2Native, RequestedR6, RequestedR7                             bool
}

func selectAutomaticLabProofs(o automaticLabProofOptions) (runR6, runR7 bool) {
	// Do not weaken or reinterpret existing explicit flag validation.
	if o.RequestedR6 || o.RequestedR7 {
		return o.RequestedR6, o.RequestedR7
	}
	if !o.Active || !o.Authorized || o.R2Native ||
		strings.TrimSpace(o.Output) == "" ||
		strings.TrimSpace(o.Cookie) != "" ||
		strings.TrimSpace(o.SessionCookieEnv) != "" ||
		strings.TrimSpace(o.AuthContexts) != "" ||
		strings.TrimSpace(o.SessionVerifyURL) != "" ||
		strings.TrimSpace(o.MutillidaeUserEnv) != "" ||
		strings.TrimSpace(o.MutillidaePasswordEnv) != "" ||
		strings.TrimSpace(o.Profile) != "" ||
		strings.TrimSpace(o.WorkflowIDs) != "" {
		return false, false
	}
	// Reuse strict current mode validators: exact host/port/root, bounded
	// request limits, authorization and no URL query/credentials.
	if validateR6SQLLabMode(o.Target, o.Scope, o.Output,
		o.Active, o.Authorized, o.MaxRequests, o.MaxActive) == nil {
		return true, false
	}
	if validateR7TraversalLabMode(o.Target, o.Scope, o.Output,
		o.Active, o.Authorized, o.MaxRequests, o.MaxActive) == nil {
		return false, true
	}
	return false, false
}
