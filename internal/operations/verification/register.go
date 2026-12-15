package verification

import "github.com/thackme/vulnora/internal/operations/contract"

func Register(reg contract.Registry) {
	reg["verify.cve_2024_4577_marker"] = CVE20244577Marker
	reg["verify.cve_2017_9841_marker"] = CVE20179841Marker
	reg["verify.r6_sqlite_lab"] = R6SQLiteLab
	reg["verify.r8_lifecycle_fixture"] = R8LifecycleFixture
	reg["verify.r8_authorization_fixture"] = R8AuthorizationFixture
	reg["verify.cgi_prerequisite"] = CGIPrerequisite
	reg["verify.r2_session_progress"] = R2SessionProgress
	reg["verify.mutillidae_upload_bounded"] = MutillidaeUploadBounded
	reg["verify.form_surface"] = FormSurface
	reg["verify.generic_upload_policy_controls"] = R3GenericUploadControls
	reg["verify.r3_application_upload"] = R3ApplicationUpload
	reg["verify.php_serialized_post_controls"] = PHPSerializedPOSTControls
	reg["verify.session_evidence"] = SessionEvidence
	reg["verify.chain_dependency"] = ChainDependency
	reg["verify.command_injection_lab"] = CommandInjectionLab
	reg["verify.dvwa_command_bounded"] = DVWACommandBounded
	reg["verify.traversal_canary"] = TraversalCanary
	reg["verify.browser_xss_execution"] = BrowserXSSExecution
	reg["verify.php_sql_boolean"] = PHPSQLBooleanProof
	reg["verify.sql_semantic_controls"] = SQLSemanticControls
	reg["verify.sql_boolean_get"] = GenericSQLGet
	reg["verify.sql_error_get"] = GenericSQLErrorGet
	reg["verify.sql_boolean_post"] = GenericSQLPost
	reg["verify.html_marker"] = HTMLMarker
	reg["verify.php_loose_comparison"] = PHPLooseComparison
	reg["verify.php_deserialization_canary"] = PHPDeserializationCanary
	reg["verify.canary"] = Canary
	reg["verify.upload_retrieval"] = UploadRetrieval
	reg["verify.identity_marker"] = IdentityMarker
	reg["verify.authorization_policy"] = AuthorizationPolicy
}
