package scanner

// r2CGIBudgetAvailable reserves the single approved CGI prerequisite GET
// against both HTTP ceilings. The active ceiling may be lower than the
// configured limit when independent probes have reserved capacity.
func r2CGIBudgetAvailable(totalUsed, activeUsed, totalLimit, activeLimit int) bool {
	return totalLimit > 0 && activeLimit > 0 && totalUsed < totalLimit && activeUsed < activeLimit
}
