#!/usr/bin/env python3
"""Truthful requirement-level summary: never equate fixture pass with scanner proof."""
import json, pathlib, sys
p=pathlib.Path(sys.argv[1]).resolve()
def load(f):
 x=p/f
 if not x.exists(): raise SystemExit('Missing evidence file: '+str(x))
 return json.loads(x.read_text(encoding='utf-8-sig'))
controls=load('fixture-controls.json')
scan=load('p387-scan.json')
matrix=load('p387-detection-matrix.json')
areas={'R1':'File inclusion','R2':'PHP runtime memory/session/CGI/FPM','R3':'File upload policy and execution','R4':'Deserialization','R5':'Command injection','R6':'SQL injection','R7':'Path traversal','R8':'Authentication/session','R9':'PHP configuration exposure'}
lines=['# Frozen Vulnora mentor demonstration — evidence summary','',f"Scan status: **{scan.get('status','unknown')}**; source: `p387-scan.json`",f"Fixture controls: {controls.get('passed',0)} pass / {controls.get('failed',0)} fail / {controls.get('blocked',0)} blocked",'', '| Area | Control evidence | Scanner evidence | Demonstration limit |','|---|---|---|---|']
for rid,label in areas.items():
 c=[x for x in controls.get('controls',[]) if x.get('area')==rid]
 m=[x for x in matrix.get('cases',[]) if x.get('area')==rid]
 ctrl=', '.join(f"{x.get('control','?')}={x.get('result','?')}" for x in c) or 'No standalone fixture control'
 positives=[x for x in m if x.get('case')=='positive']; negatives=[x for x in m if x.get('case')=='negative']
 matched=sum(bool(x.get('detected')) for x in positives)
 scanner=f'{matched}/{len(positives)} positive endpoint matches; {sum(bool(x.get("detected")) for x in negatives)}/{len(negatives)} negative endpoint matches' if m else 'Separate runtime evidence required'
 limit={'R2':'Separate CGI/FPM + prior native diagnostic; no generic CVE exploitation proof','R3':'Matched URL alone does not establish arbitrary PHP execution','R4':'Harmless __wakeup does not prove gadget chain','R5':'Harmless bounded marker only','R6':'Requires pdo_sqlite for positive fixture','R8':'Protected access/session controls, not an auth bypass','R9':'Exposure is not arbitrary code execution'}.get(rid,'Review source effect and secure negative before claim')
 lines.append(f'| {rid} — {label} | {ctrl.replace("|","/")} | {scanner} | {limit} |')
lines += ['', '## Presentation rules','', '- A verified fixture means the laboratory behaved as configured; it is **not automatically** a scanner-confirmed vulnerability.', '- Review actual finding IDs, `verified_effect`, `evidence`, workflow outcomes, and negative controls in saved JSON.', '- R2 is not covered by the general loopback PHP built-in server: show separately captured CGI/FPM and ASan evidence, including scope limitations.', '- The executable comes from the SHA-256-verified frozen package. The workflow definitions and lab fixtures come from the local repository, which must remain unchanged during the replay.', '- Formal mentor signoff is deferred (0/31).', '', '## Evidence files', '', '- `demo-provenance.json`: frozen archive identity and paths', '- `fixture-controls.json`: independent PHP fixture checks', '- `p387-scan.json`: actual frozen-scanner scan', '- `p387-detection-matrix.json`: per-fixture endpoint matches', '- `p387-diagnostics.json`: skipped workflow reasons and request budget', '- `p387-report.html` / `.json` / `.md`: offline human-readable assessment', '- `installed-workflows.txt`: loaded workflow inventory', '- `p387-scan-stdout.txt` and `p387-scan-stderr.txt`: raw scanner console output', '']
(p/'evidence-summary.md').write_text('\n'.join(lines),encoding='utf-8')
print('Scan:',scan.get('status'),'| fixture failures:',controls.get('failed'),'| positive endpoint matches:',matrix.get('matched_positive_cases'))
print('Evidence summary:',p/'evidence-summary.md')
if scan.get('status')!='completed' or controls.get('failed',0): sys.exit(2)
