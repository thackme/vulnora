# Vulnora v0.83: Cross-Application Compatibility Tests and Diagnostics

## Changes
- Added `request-compose -report-only`: reads a previously generated input inventory and request-template bundle and writes **only** `compatibility_report.json`. It does not issue HTTP traffic, produce executable templates, or generate workflow files. It returns a report even when no eligible GET forms exist.
- Existing `request-compose` behavior is preserved: normal composition fails closed when there are no eligible candidates.
- Added test fixtures for **two different local test applications**: a query-bearing discovery page with a search field and an application with a separately routed GET filter form. Both run through offline composition and authorized, bounded two-operation workflow execution.
- Added regression tests for protected pages returning a redirect, POST-only inputs, and two-control GET forms. Redirects and unsupported forms must not be promoted to valid assessment inputs.

## Windows validation
From your existing project folder, retain your previously generated inventory/templates. First run the new offline compatibility report:

```powershell
.\vulnora.exe request-compose -inventory .\inventory-v073.json -templates .\templates-v073.json -baseline hello -changed world -out-dir .\compat-v083 -report-only
Get-Content .\compat-v083\compatibility_report.json
```

This is diagnostic only. To test actual candidate generation and execution, run the **existing** `request-compose` and `request-workflow` commands using a new output directory. On a second **operator-owned or explicitly authorized** private lab application, generate a new scan/inventory/templates and re-run the offline compatibility report. Never reuse templates from a different target.

## Limitations
- The added cross-application tests use local synthetic HTTP servers. They do not prove compatibility with independent production applications or full authenticated flows.
- Only reviewed, unambiguous, single-input GET forms can be automatically composed. Multi-control inputs and POST forms remain unsupported.
- Redirecting protected pages are not followed by runtime form validation; authenticated workflow execution remains out of scope.
- The only registered live operations remain `response.compare` and `response.header_observe`. There is no vulnerability confirmation or LLM workflow generation.
