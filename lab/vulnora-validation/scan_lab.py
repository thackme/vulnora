#!/usr/bin/env python3
"""P387: scan disposable 127.0.0.1 PHP fixtures and record real scanner outcomes.

This harness NEVER upgrades a lab-positive control into a Vulnora detection.
"""
import argparse
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import quote

ROOT = pathlib.Path(__file__).resolve().parents[2]
LAB = ROOT / 'lab'

# Every link is an intentionally owned, bounded fixture. No third-party URLs.
CASES = [
    ('R1','positive','/r1-fi-positive.php?page=r1-fi-canary.txt'),
    ('R1','negative','/r1-fi-secure.php?page=r1-fi-canary.txt'),
    ('R3','positive','/upload-vulnerable/upload.php'),
    ('R3','negative','/upload-secure/upload.php'),
    ('R4','positive','/deser-vulnerable.php?data='+quote('O:16:"VulnoraLabCanary":0:{}')),
    ('R4','negative','/deser-secure.php?data='+quote('O:16:"VulnoraLabCanary":0:{}')),
    ('R5','positive','/command-vulnerable.php?input='+quote('VULNORA_CMD_BASE')),
    ('R5','negative','/command-secure.php?input='+quote('VULNORA_CMD_BASE')),
    ('R6','positive','/sql-vulnerable.php?item=1'),
    ('R6','negative','/sql-secure.php?item=1'),
    ('R7','positive','/traversal-vulnerable.php?file=r1-fi-canary.txt'),
    ('R7','negative','/traversal-secure.php?file=r1-fi-canary.txt'),
    ('R8','positive','/r8-session-fixture.php?action=protected'),
    ('R8','positive','/r8-authorization-vulnerable.php'),
    ('R8','negative','/r8-authorization-secure.php'),
    ('R9','positive','/phpinfo.php'),
    ('R9','positive','/error-demo.php?show=1'),
    ('R9','negative','/error-clean.php'),
]

def landing(docroot):
    html = ['<!doctype html><html><head><title>Vulnora P387 loopback lab</title></head><body><h1>Authorized Vulnora lab</h1>']
    for area, variant, path in CASES:
        html.append('<a href="'+path.replace('&','&amp;').replace('"','&quot;')+'">'+area+' '+variant+'</a>')
    # Provide harmless forms for automatic input inventory; not an exploit request.
    for endpoint, param in [('/r1-fi-positive.php','page'),('/r1-fi-secure.php','page'),
                            ('/command-vulnerable.php','input'),('/command-secure.php','input'),
                            ('/sql-vulnerable.php','item'),('/sql-secure.php','item'),
                            ('/traversal-vulnerable.php','file'),('/traversal-secure.php','file')]:
        html.append('<form method="get" action="'+endpoint+'"><input name="'+param+'" value="1"><button>Check</button></form>')
    html.append('<a href="/upload-vulnerable/index.php">R3 upload form positive</a>')
    html.append('<a href="/upload-secure/index.php">R3 upload form negative</a>')
    html.append('</body></html>')
    (docroot/'p387-index.html').write_text('\n'.join(html),encoding='utf8')
    # The disposable PHP docroot gets its own generated landing page. Using /
    # permits path-scoped active lab budgets without widening the target scope.
    (docroot/'index.php').write_text('\n'.join(html),encoding='utf8')

def scan_items(scan):
    items=[]
    for kind in ('findings','observations'):
        for obj in scan.get(kind,[]) or []:
            if isinstance(obj,dict):
                url=str(obj.get('url') or obj.get('endpoint') or obj.get('target') or '')
                items.append({'type':kind,'name':str(obj.get('name') or ''),
                              'status':str(obj.get('status') or ''),'url':url,
                              'verified_effect':str(obj.get('verified_effect') or ''),
                              'rule_id':str(obj.get('rule_id') or ''),
                              'vulnerability_id':str(obj.get('vulnerability_id') or '')})
    return items

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--php',default='php',help='PHP CLI executable')
    ap.add_argument('--vulnora',default=str(ROOT/'vulnora.exe' if sys.platform=='win32' else ROOT/'vulnora-linux'))
    ap.add_argument('--output-dir',default='p387-scan-results')
    ap.add_argument('--max-requests',type=int,default=160)
    ap.add_argument('--max-active-requests',type=int,default=80,
                    help='finite active probe budget for the disposable 127.0.0.1 lab (default: 80)')
    args=ap.parse_args()
    if args.max_requests<20 or args.max_requests>300: ap.error('max-requests must be between 20 and 300')
    if args.max_active_requests<1 or args.max_active_requests>80:
        ap.error('max-active-requests must be between 1 and 80')
    if args.max_active_requests>args.max_requests:
        ap.error('max-active-requests cannot exceed max-requests')
    out=pathlib.Path(args.output_dir).resolve();out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vulnora-p387-') as tmp:
        docroot=pathlib.Path(tmp)/'www'
        shutil.copytree(LAB,docroot,ignore=shutil.ignore_patterns('*.zip','*.log','*.bak','vulnora-validation','p368-coverage','r2cgi','r2fpm'))
        # The source lab may contain artifacts from earlier manual runs. Clean
        # only the disposable copy so absent-before-upload attribution is valid.
        for filename in ('vulnora-r3-allowed.txt', 'vulnora-r3-exec.php'):
            (docroot / 'upload-vulnerable' / 'received' / filename).unlink(missing_ok=True)
        landing(docroot)
        with socket.socket() as s:
            s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
        origin=f'http://127.0.0.1:{port}'
        server=subprocess.Popen([args.php,'-S',f'127.0.0.1:{port}','-t',str(docroot)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(70):
                if server.poll() is not None: raise RuntimeError('PHP lab server terminated')
                try:
                    with urllib.request.urlopen(origin+'/',timeout=.3) as res:
                        if res.status==200: break
                except Exception: time.sleep(.1)
            else: raise RuntimeError('PHP lab did not start')
            target=origin+'/'
            scan_path=out/'p387-scan.json'
            approval = out/'p387-r3-approval.json'
            approval.write_text(json.dumps({'action_url':origin+'/upload-vulnerable/upload.php','parameter':'file','accept_marker':'VULNORA_UPLOAD_ACCEPTED','reject_marker':'VULNORA_UPLOAD_REJECTED','retrieval_url':origin+'/r3-proof.php','retrieval_marker':'VULNORA_R3_INERT_ALLOWED','execution_control':True,'execution_url':origin+'/upload-vulnerable/received/vulnora-r3-exec.php','execution_marker':'VULNORA_R3_FIXED_PHP_EXECUTED'}, indent=2),encoding='utf8')
            cmd=[args.vulnora,'scan','-u',target,'-scope','path','-active','-authorize-lab',
                 '-workflows',str(ROOT/'workflows'),'-rules',str(ROOT/'checks'),
                 '-advisories',str(ROOT/'intelligence/php-advisories.json'),
                 '-r3-control-file',str(approval),'-max-pages','60','-max-requests',str(args.max_requests),
                 '-max-active-requests',str(args.max_active_requests),'-fi-canary','r1-fi-canary.txt','-fi-marker','VULNORA_R1_PAIRED_CANARY_2026_65','-timeout','10s','-output',str(scan_path)]
            scan_env = dict(__import__('os').environ)
            scan_env['VULNORA_R8_LIFECYCLE_APPROVED'] = 'YES'
            scan_env['VULNORA_R8_AUTHZ_APPROVED'] = 'YES'
            scanned=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True,timeout=180,env=scan_env)
            (out/'p387-scan-stdout.txt').write_text(scanned.stdout,encoding='utf8')
            (out/'p387-scan-stderr.txt').write_text(scanned.stderr,encoding='utf8')
            if scanned.returncode: raise RuntimeError(f'Vulnora scan exited {scanned.returncode}: {scanned.stderr[-1200:]}')
            if not scan_path.exists(): raise RuntimeError('Vulnora scan did not save JSON')
            scan=json.loads(scan_path.read_text(encoding='utf-8-sig'))
            items=scan_items(scan)
            scan_status=str(scan.get('status') or scan.get('scan_status') or 'unknown').lower()
            scanner_errors=[str(e) for e in (scan.get('errors') or [])]
            skipped=[{'id':str(w.get('id') or ''),'reason':str(w.get('reason') or '')}
                     for w in (scan.get('skipped_workflows') or []) if isinstance(w,dict)]
            diagnostics={'scan_status':scan_status,'scanner_errors':scanner_errors,
                         'skipped_workflows':skipped,
                         'stats':scan.get('stats') or {},
                         'report_generation':'pending' if scan_status=='completed' else 'skipped_non_completed_scan'}
            (out/'p387-diagnostics.json').write_text(json.dumps(diagnostics,indent=2)+'\n',encoding='utf8')
            table=[]
            for area,variant,path in CASES:
                # Compare by endpoint path, not exact query (scanner may use alternate bounded probes).
                endpoint=path.split('?')[0]
                # URL coincidence is insufficient: file-inclusion evidence at an R7
                # URL must not be counted as a traversal-specific validation.
                matched=[x for x in items if endpoint in x['url'] and
                         (area != 'R7' or x['rule_id'] == 'generic-path-traversal')]
                table.append({'area':area,'case':variant,'endpoint':endpoint,
                              'detected':bool(matched),'detections':matched})
            report={'tool':'Vulnora P387 scanner-to-fixture evidence matrix',
                    'scope':'disposable 127.0.0.1 owned lab',
                    'scan_status':scan_status,
                    'expected_fixture_cases':len(table),
                    'matched_positive_cases':sum(x['detected'] for x in table if x['case']=='positive'),
                    'matched_negative_cases':sum(x['detected'] for x in table if x['case']=='negative'),
                    'cases':table,'scanner_findings':items,
                    'interpretation':'Matched means scanner emitted a finding/observation for that path; it does not prove correct severity, effect, or absence of false positives. Unmatched positives need investigation; unmatched negatives alone do not prove a working negative test.'}
            (out/'p387-detection-matrix.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
            # Preserve partial/failed scan evidence without misrepresenting it as complete.
            # evidence-report intentionally rejects non-completed input; do not bypass its gate.
            print(scanned.stdout[-5000:])
            print('Positive fixture URLs matched:',report['matched_positive_cases'],'/',sum(x['case']=='positive' for x in table))
            print('Negative fixture URLs matched:',report['matched_negative_cases'],'/',sum(x['case']=='negative' for x in table))
            r3_proofs=[a for a in (scan.get('parameter_assessments') or []) if isinstance(a,dict) and a.get('parameter')=='fixed_php_execution_control']
            r3_verified=any(a.get('outcome')=='fixed_script_execution_observed' for a in r3_proofs)
            print('R3 scanner-side fixed PHP execution proof:', 'verified' if r3_verified else 'not verified', '|', r3_proofs)
            if not r3_verified: print('P388 R3 acceptance remains pending: no scanner-side execution proof')
            print('Evidence matrix:',out/'p387-detection-matrix.json')
            if scan_status != 'completed':
                print('INCOMPLETE SCAN:',scan_status,'— offline evidence-report skipped (requires completed scan)')
                for err in scanner_errors:
                    print('Scanner error:',err)
                for w in skipped:
                    reason=w['reason'].lower()
                    if any(key in reason for key in ('budget','exhaust','error','failed','timeout')):
                        print('Skipped workflow:',w['id'],w['reason'])
                print('Diagnostics:',out/'p387-diagnostics.json')
                return 2
            # Assess report on actual generated scan JSON, without any additional HTTP traffic.
            rep=[args.vulnora,'evidence-report','-inputs',str(scan_path),'-output',str(out/'p387-report.json'),
                 '-markdown',str(out/'p387-report.md'),'-html',str(out/'p387-report.html')]
            result=subprocess.run(rep,cwd=ROOT,capture_output=True,text=True,timeout=60)
            (out/'p387-report-command.txt').write_text(result.stdout+'\n'+result.stderr,encoding='utf8')
            print(result.stdout)
            if result.returncode: raise RuntimeError('Offline evidence-report failed: '+result.stderr[-800:])
        finally:
            server.terminate()
            try: server.wait(timeout=3)
            except subprocess.TimeoutExpired: server.kill();server.wait(timeout=3)
    return 0

if __name__=='__main__': sys.exit(main())
