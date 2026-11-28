package scanner

// Mutillidae's installed training handler cycles 0 -> 1 -> 5 -> 0.
// Only this exact sequence may be used by explicitly approved private-lab login.
func mutNextSecurityLevel(current string) (string, bool) {
	switch current {
	case "0":
		return "1", true
	case "1":
		return "5", true
	case "5":
		return "0", true
	default:
		return "", false
	}
}
