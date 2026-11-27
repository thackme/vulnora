#!/usr/bin/env python3
"""Compare two native-platform scan reports of the same authorized target.
Intentionally excludes timestamps and environmental ordering; never asserts CVE exploitation.
"""
import argparse, collections, hashlib, json, pathlib, sys

p=argparse.ArgumentParser(); p.add_argument('windows'); p.add_argument('linux'); p.add_argument('--output',required=True)
a=p.parse_args()
def load(path):
    with open(path,encoding='utf-8-sig') as f: return json.load(f)
def normalized(rows, keys):
    out=[]
    for r in rows or []:
        if isinstance(r,dict):
            out.append(tuple(str(r.get(k,'')) for k in keys))
    return sorted(out)
def fingerprints(j):
    return {
      'findings':normalized(j.get('findings'),('rule_id','vulnerability_id','category','classification','severity','url','endpoint')),
      'workflows':normalized(j.get('workflow_outcomes'),('id','outcome','reason')),
      'advisories':normalized(j.get('advisory_assessments'),('id','version_status','exposure_status')),
    }
w=load(a.windows); l=load(a.linux)
if not isinstance(w,dict) or not isinstance(l,dict): sys.exit('Invalid scan result type')
result={'schema_version':1,'purpose':'same-target native Windows/Linux live passive scanner comparison',
        'windows_target':w.get('target'),'linux_target':l.get('target'),
        'windows_status':w.get('status'),'linux_status':l.get('status'),
        'windows_sha256':hashlib.sha256(pathlib.Path(a.windows).read_bytes()).hexdigest(),
        'linux_sha256':hashlib.sha256(pathlib.Path(a.linux).read_bytes()).hexdigest(),
        'request_limits':'read-only, active disabled, auto-probes disabled, max-pages 5',
        'limitations':['A live passive scan is not an exploitability demonstration.',
         'Equivalent scanner results for one deployment do not establish universal PHP CGI/FPM compatibility.',
         'Dynamic application responses and network timing may cause legitimate differences.',
         'R2 ASan/stale-state and CGI argument-impact remain separate acceptance boundaries.']}
if result['windows_target']!=result['linux_target'] or not result['windows_target']:
    result['decision']='blocked_different_targets'
elif w.get('status') != 'completed' or l.get('status') != 'completed':
    result['decision']='review_required_incomplete_scan'
else:
    wf,lf=fingerprints(w),fingerprints(l)
    result['comparison']={k:{'match':wf[k]==lf[k],'windows_count':len(wf[k]),'linux_count':len(lf[k]),
                         'windows_only':list((collections.Counter(wf[k])-collections.Counter(lf[k])).elements())[:20],
                         'linux_only':list((collections.Counter(lf[k])-collections.Counter(wf[k])).elements())[:20]} for k in wf}
    if not wf['findings'] and not wf['workflows'] and not wf['advisories']:
        result['decision']='review_required_no_comparable_evidence'
    else:
        result['decision']='same_target_live_passive_parity_passed' if all(x['match'] for x in result['comparison'].values()) else 'review_required_native_result_difference'
pathlib.Path(a.output).parent.mkdir(parents=True,exist_ok=True)
pathlib.Path(a.output).write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print('P391 live native scanner parity:',result['decision'])
print('Evidence:',a.output)
if result['decision']!='same_target_live_passive_parity_passed':sys.exit(2)
