package operations

import "testing"

func TestDefaultRegistryOperations(t *testing.T) {
	expected := []string{
		"verify.r8_lifecycle_fixture",
		"verify.r8_authorization_fixture",
		"verify.r6_sqlite_lab",
		"advisory.upstream_affected",
		"auth.dvwa_security_low",
		"auth.form_login",
		"auth.verify_session",
		"http.chain_token_bind",
		"http.form_action",
		"http.form_encode",
		"http.form_extract",
		"http.form_field_replace",
		"http.form_get_url",
		"http.form_refresh",
		"http.get",
		"http.multipart_encode",
		"http.parameter_remove",
		"http.parameter_replace",
		"http.request",
		"php.error_detect",
		"php.info_page_detect",
		"php.version_disclosed",
		"response.auth_challenge",
		"response.auth_context_difference",
		"response.auth_marker_observed",
		"response.auth_transition",
		"response.authorization_decision",
		"response.body_contains",
		"response.phpinfo_public",
		"response.body_not_contains",
		"response.chain_token_extract",
		"response.compare",
		"response.content_type_is",
		"response.cookie_httponly",
		"response.cookie_secure",
		"response.header_contains",
		"response.header_exists",
		"response.policy_outcome_is",
		"response.policy_violation_observed",
		"response.post_reflection_new",
		"response.post_session_policy",
		"response.reflection_context_observed",
		"response.reflection_new",
		"response.role_marker_exclusive",
		"response.session_continuity_observed",
		"response.session_cookie_issued",
		"response.session_id_rotated",
		"response.session_invalidation_observed",
		"response.session_reuse_denied",
		"response.session_timeout_outcome",
		"response.status_is",
		"response.body_regex",
		"response.header_regex",
		"response.body_contains_any",
		"response.body_contains_all",
		"response.status_in",
		"time.wait",
		"verify.authorization_policy",
		"verify.browser_xss_execution",
		"verify.canary",
		"verify.cgi_prerequisite",

		// New operations
		"verify.cve_2017_9841_marker",
		"verify.cve_2024_4577_marker",

		"verify.r2_session_progress",
		"verify.chain_dependency",
		"verify.command_injection_lab",
		"verify.dvwa_command_bounded",
		"verify.form_surface",
		"verify.generic_upload_policy_controls",
		"verify.html_marker",
		"verify.identity_marker",
		"verify.mutillidae_upload_bounded",
		"verify.php_deserialization_canary",
		"verify.php_serialized_post_controls",
		"verify.php_loose_comparison",
		"verify.php_sql_boolean",
		"verify.session_evidence",
		"verify.sql_boolean_get",
		"verify.sql_error_get",
		"verify.sql_boolean_post",
		"verify.sql_semantic_controls",
		"verify.traversal_canary",
		"verify.upload_retrieval",
		"verify.r3_application_upload",
	}

	registry := DefaultRegistry()

	if len(registry) != len(expected) {
		t.Fatalf("expected %d operations, got %d", len(expected), len(registry))
	}

	for _, name := range expected {
		if registry[name] == nil {
			t.Errorf("missing operation %q", name)
		}
	}
}
