// Package response implements generic HTTP response analysis operations.
package response

import (
	"github.com/thackme/vulnora/internal/operations/contract"
)

func Register(reg contract.Registry) {
	reg["response.post_session_policy"] = PostSessionPolicy
	reg["response.chain_token_extract"] = ChainTokenExtract
	reg["response.reflection_new"] = ReflectionNew
	reg["response.reflection_context_observed"] = ReflectionContextObserved
	reg["response.post_reflection_new"] = PostReflectionNew
	reg["time.wait"] = Wait
	reg["response.session_timeout_outcome"] = SessionTimeoutOutcome
	reg["response.auth_challenge"] = AuthChallenge
	reg["response.auth_transition"] = AuthTransition
	reg["response.auth_context_difference"] = AuthContextDifference
	reg["response.auth_marker_observed"] = AuthMarkerObserved
	reg["response.role_marker_exclusive"] = RoleMarkerExclusive
	reg["response.policy_violation_observed"] = PolicyViolationObserved
	reg["response.authorization_decision"] = AuthorizationDecision
	reg["response.policy_outcome_is"] = PolicyOutcomeIs
	reg["response.session_continuity_observed"] = SessionContinuityObserved
	reg["response.session_cookie_issued"] = SessionCookieIssued
	reg["response.session_invalidation_observed"] = SessionInvalidationObserved
	reg["response.session_id_rotated"] = SessionIDRotated
	reg["response.session_reuse_denied"] = SessionReuseDenied
	reg["response.cookie_secure"] = CookieSecure
	reg["response.cookie_httponly"] = CookieHTTPOnly
	reg["response.header_contains"] = HeaderContains
	reg["response.body_contains"] = BodyContains
	reg["response.phpinfo_public"] = PHPInfoPublic
	reg["response.status_is"] = StatusIs
	reg["response.compare"] = Compare
	reg["response.body_not_contains"] = BodyNotContains
	reg["response.header_exists"] = HeaderExists
	reg["response.content_type_is"] = ContentTypeIs
	reg["response.body_regex"] = BodyRegex
	reg["response.header_regex"] = HeaderRegex
	reg["response.body_contains_any"] = BodyContainsAny
	reg["response.body_contains_all"] = BodyContainsAll
	reg["response.status_in"] = StatusIn
}
