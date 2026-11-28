#!/usr/bin/env python3
"""Reclassify an already completed, source-attested level-0 Mutillidae R3 report.

Creates a NEW derived JSON without network requests or modifying the original.
Only exact three-request inert extension acceptance is promoted. This is a
confirmation of missing extension restriction, not file execution or RCE.
"""
from pathlib import Path
from urllib.parse import urlsplit
import argparse
import hashlib
import ipaddress
import json
import sys

WORKFLOW = 'r3-mutillidae-upload-bounded'
OUTCOME = 'unrestricted_extension_acceptance_observed'
ENDPOINT = '/mutillidae/index.php'
QUERY = 'page=upload-file.php'
NAME = 'Unrestricted file-extension acceptance in authorized Mutillidae level-0 lab'


def private_lab_url(url, endpoint=False):
    try:
        u = urlsplit(url)
        ip = ipaddress.IPv4Address(u.hostname)
    except (ValueError, TypeError):
        return False
    private = (ip in ipaddress.IPv4Network('10.0.0.0/8') or
               ip in ipaddress.IPv4Network('172.16.0.0/12') or
               ip in ipaddress.IPv4Network('192.168.0.0/16') or
               ip in ipaddress.IPv4Network('127.0.0.0/8'))
    if not private or u.scheme != 'http' or u.username or u.password or u.fragment:
        return False
    if endpoint:
        return u.path == ENDPOINT and u.query == QUERY
    return u.path == '/mutillidae/' and not u.query


def extension_finding(report):
    if report.get('status') != 'completed' or not private_lab_url(report.get('target', '')):
        raise ValueError('requires a completed authorized private /mutillidae/ scan')
    if report.get('auth_status') != 'authenticated_verified_with_credentials':
        raise ValueError('source scan lacks verified credential authentication')
    security = report.get('mutillidae_security') or {}
    if security.get('verified_level') != '0' or security.get('status') not in ('verified', 'observed'):
        raise ValueError('source scan lacks validated level-0 setting')
    if report.get('errors'):
        raise ValueError('source scan contains scanner errors')
    matching = [a for a in report.get('parameter_assessments', []) if a.get('workflow') == WORKFLOW]
    if len(matching) != 1:
        raise ValueError('requires exactly one R3 workflow assessment')
    a = matching[0]
    if (a.get('outcome') != OUTCOME or a.get('method') != 'POST' or
            a.get('parameter') != 'filename' or not private_lab_url(a.get('url', ''), endpoint=True)):
        raise ValueError('source does not attest exact accepted extension controls')
    source_target = urlsplit(report['target'])
    endpoint_target = urlsplit(a['url'])
    if (source_target.hostname, source_target.port) != (endpoint_target.hostname, endpoint_target.port):
        raise ValueError('R3 evidence endpoint differs from scan target')
    if 'inert PNG' not in a.get('reason', '') or '.invalidext' not in a.get('reason', '') or 'both accepted' not in a.get('reason', ''):
        raise ValueError('source does not describe both approved inert controls')
    stats = report.get('stats') or {}
    if stats.get('active_requests', 0) < 2 or stats.get('requests_total', 0) < 3:
        raise ValueError('source request counters do not support bounded upload proof')
    if any(f.get('rule_id') == WORKFLOW for f in report.get('findings', [])):
        raise ValueError('R3 extension finding already exists; no duplicate promotion')
    return {
        'kind': 'finding',
        'rule_id': WORKFLOW,
        'vulnerability_id': 'php.upload_extension_validation',
        'name': NAME,
        'severity': 'low',
        'status': 'confirmed',
        'url': a['url'],
        'parameter': 'filename',
        'evidence': 'Three-request approved control: verified level 0; inert PNG .png and .invalidext uploads each returned a filename-specific server file-moved confirmation',
        'verified_effect': 'The authorized upload handler accepted inert PNG content under both the allowed .png extension and the unexpected .invalidext extension',
        'exploitability_status': 'bounded_effect_verified',
        'cvss_not_scored_reason': 'No verified file retrieval, execution, storage exposure, or downstream security impact; extension acceptance alone does not support a CVSS base score',
        'description': 'The level-0 upload handler accepted a file bearing an unexpected filename extension. This establishes lax server-side extension validation in the authorized training lab, not that an executable file was accepted or reachable.',
        'remediation': 'Enforce a server-side extension allowlist with content validation, store uploads outside web-executable directories, and restrict access to uploaded files.',
    }


def process(input_path, output_path):
    source = Path(input_path).resolve()
    dest = Path(output_path).resolve()
    if source == dest:
        raise ValueError('cannot replace original report')
    if dest.exists():
        raise ValueError('output already exists; do not overwrite existing evidence')
    data = source.read_bytes()
    if len(data) > 10 * 1024 * 1024:
        raise ValueError('report exceeds the 10 MB ceiling')
    report = json.loads(data)
    finding = extension_finding(report)
    report.setdefault('findings', []).append(finding)
    report['offline_reclassification'] = {
        'method': 'bounded_r3_extension_policy_finding_v1',
        'no_network_requests': True,
        'original_filename': source.name,
        'original_sha256': hashlib.sha256(data).hexdigest(),
        'source_outcome': OUTCOME,
        'limitation': 'Only extension validation is confirmed; no executable content or downstream impact tested',
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open('x', encoding='utf-8') as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
        fh.write('\n')
    print(f'Created derived evidence: {dest} | +1 low-severity confirmed extension-policy finding | no network requests')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    try:
        process(args.input, args.output)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        sys.exit(2)
