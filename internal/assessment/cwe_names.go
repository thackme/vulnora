package assessment

// cweName is an explicit, audited subset of MITRE CWE 5.0 weakness names.
// A missing mapping is not inferred from the CVSS, OWASP category, or severity.
func cweName(id string) string {
	switch id {
	case "CWE-22":
		return "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"
	case "CWE-78":
		return "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
	case "CWE-79":
		return "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
	case "CWE-89":
		return "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
	case "CWE-94":
		return "Improper Control of Generation of Code ('Code Injection')"
	case "CWE-98":
		return "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')"
	case "CWE-183":
		return "Permissive List of Allowed Inputs"
	case "CWE-200":
		return "Exposure of Sensitive Information to an Unauthorized Actor"
	case "CWE-434":
		return "Unrestricted Upload of File with Dangerous Type"
	case "CWE-502":
		return "Deserialization of Untrusted Data"
	case "CWE-209":
		return "Generation of Error Message Containing Sensitive Information"
	case "CWE-538":
		return "Insertion of Sensitive Information into Externally-Accessible File or Directory"
	case "CWE-693":
		return "Protection Mechanism Failure"
	case "CWE-639":
		return "Authorization Bypass Through User-Controlled Key"
	case "CWE-614":
		return "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"
	case "CWE-1004":
		return "Sensitive Cookie Without 'HttpOnly' Flag"
	case "CWE-1275":
		return "Sensitive Cookie with Improper SameSite Attribute"
	default:
		return ""
	}
}

// cweLabel is presentation-only. It never creates an ID or finding.
func cweLabel(id string) string {
	if id == "" {
		return "Not assigned"
	}
	if name := cweName(id); name != "" {
		return id + ": " + name
	}
	return id // Unknown IDs retain their source value; no name is invented.
}

// WorkflowDeclaredBasis marks CWE/OWASP values declared by a workflow author.
const WorkflowDeclaredBasis = "workflow_declared_not_additional_proof"

// AdvisoryDeclaredBasis marks CWE/OWASP values declared by a curated advisory
// record. They describe the published CVE, not proof about the target.
const AdvisoryDeclaredBasis = "advisory_declared_not_additional_proof"

// CWEName exposes the audited CWE name table; unknown IDs return "".
func CWEName(id string) string { return cweName(id) }
