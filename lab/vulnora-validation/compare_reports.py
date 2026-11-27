#!/usr/bin/env python3
"""Strictly compare offline assessment semantics across Windows and Linux.

Generate the two reports from identical saved scan JSON. Normalize only
transient loopback port numbers, keeping endpoints, classifications, CVSS,
workflow decisions, and evidence intact. Never call this proof of native
runtime equivalence; it verifies the offline reporting stage only.
"""
import argparse
import json
import re
from pathlib import Path

# Compare assessment semantics, not machine-specific source paths or timestamps.
# Findings and observations must be compared by CONTENT rather than only counts;
# unchanged totals can otherwise conceal a lost or reclassified finding.
FIELDS = {
    'assessment_matrix': ('reference','group','category','endpoint','classification','severity',
                          'risk_review','risk_level','risk_basis','confidence','mapping_basis',
                          'exploitability','exploitability_status','exploitability_assessment',
                          'source_exploitability','confidence_basis','evidence','sources',
                          'remediation','limitations','cvss','priority_score','verified_effect',
                          'impact_scope'),
    'advisory_review': ('id','cve_id','version_status','exposure_status','cvss','confidence',
                        'classification','review_decision','conditions_unverified',
                        'evidence','reason','remediation'),
    'workflow_outcomes': ('id','outcome','reason','findings','parameter_assessments'),
    'confirmed_findings': ('vulnerability_id','category','endpoint','parameter','classification',
                           'evidence_origin','evidence_count','cvss','evidence','verified_effect',
                           'exploitability','exploitability_status','severity','limitations',
                           'remediation','authentication'),
    'potential_findings': ('vulnerability_id','category','endpoint','parameter','classification',
                           'evidence_origin','evidence_count','cvss','evidence','verified_effect',
                           'exploitability','exploitability_status','severity','limitations',
                           'remediation','authentication'),
    'negative_controls': ('category','endpoint','parameter','classification','evidence_origin',
                          'evidence_count','evidence','limitations','authentication'),
    'observations': ('category','endpoint','parameter','classification','evidence_origin',
                     'evidence','exploitability','limitations','authentication'),
}
# Never normalize arbitrary URLs: only ephemeral loopback ports of the same host.
LOCAL_PORT = re.compile(r'http://127\.0\.0\.1:\d+(?=[/\\"\s]|$)')


def normalize(value):
    if isinstance(value, str):
        return LOCAL_PORT.sub('http://127.0.0.1:<port>', value)
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value


def selection(data):
    canonical = {}
    for section, fields in FIELDS.items():
        if not isinstance(data.get(section), list):
            raise ValueError(f'missing or invalid required section: {section}')
        rows = []
        for row in data[section]:
            if not isinstance(row, dict):
                raise ValueError(f'invalid entry in {section}')
            rows.append(normalize({k: row[k] for k in fields if k in row}))
        canonical[section] = sorted(rows, key=lambda o: json.dumps(o, sort_keys=True, ensure_ascii=False))
    return canonical


def compare(left, right):
    return selection(left) == selection(right)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('windows_json')
    p.add_argument('linux_json')
    args = p.parse_args()
    try:
        left = selection(json.loads(Path(args.windows_json).read_text(encoding='utf-8-sig')))
        right = selection(json.loads(Path(args.linux_json).read_text(encoding='utf-8-sig')))
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print(f'FAIL: invalid report input: {e}')
        return 2
    if left == right:
        print('PASS: offline report semantics match (loopback port normalized; native runtime not assessed)')
        return 0
    for key in sorted(left.keys() | right.keys()):
        if left.get(key) != right.get(key):
            print(f'MISMATCH: {key}')
            print('  Windows:', json.dumps(left.get(key), ensure_ascii=False, sort_keys=True)[:850])
            print('  Linux:  ', json.dumps(right.get(key), ensure_ascii=False, sort_keys=True)[:850])
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
