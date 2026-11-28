package scanner

import "github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"

// A server allowing an unexpected filename extension is a policy observation,
// not proof of PHP script execution, remote code execution, or exploitability.
func mutillidaeR3PolicyOutcome(d contract.MutillidaeUploadDiagnostic) (string, string) {
	if d.Requests < 3 {
		return "not_assessed", "approved upload controls did not complete; " + d.Reason
	}
	if d.Positive == "accepted_observed" && d.Negative == "rejected_observed" {
		return "policy_controls_observed", "inert .png accepted and .invalidext denied at server-reported level " + d.SecurityLevel + "; no code execution or exploitability demonstrated; clean up test files"
	}
	if d.Positive == "accepted_observed" && d.Negative == "accepted_observed" && d.SecurityLevel == "0" {
		return "unrestricted_extension_acceptance_observed", "inert PNG content with .png and .invalidext names both accepted at verified insecure Mutillidae level 0; extension policy lax; not proof of executable upload or exploitability; clean up test files"
	}
	return "inconclusive", "inert upload controls did not establish a policy result at server-reported level " + d.SecurityLevel + "; positive=" + d.Positive + " (" + d.PositiveSignals + "); negative=" + d.Negative + " (" + d.NegativeSignals + "); no vulnerability claim"
}
