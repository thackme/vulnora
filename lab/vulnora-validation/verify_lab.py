#!/usr/bin/env python3
"""Vulnora owned PHP lab: disposable, loopback-only positive/negative controls."""
import argparse
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import http.cookiejar

ROOT = pathlib.Path(__file__).resolve().parents[2]
LAB = ROOT / 'lab'


def request(opener, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with opener.open(req, timeout=5) as result:
            return result.status, result.read(131072).decode('utf-8', 'replace')
    except urllib.error.HTTPError as error:
        return error.code, error.read(131072).decode('utf-8', 'replace')


def multipart_named(filename, content):
    # The only executable payload this verifier ever emits is a fixed echo.
    boundary = 'VULNORA_P388_FIXED_CONTROL'
    payload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
               f'Content-Type: application/octet-stream\r\n\r\n{content}\r\n--{boundary}--\r\n').encode('utf-8')
    return payload, {'Content-Type': 'multipart/form-data; boundary=' + boundary}


def multipart():
    boundary = 'VULNORA_LAB_ONLY_2026'
    payload = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="vulnora-r3-allowed.txt"\r\n'
               f'Content-Type: text/plain\r\n\r\nVULNORA_R3_INERT_ALLOWED\n\r\n--{boundary}--\r\n').encode()
    return payload, {'Content-Type': 'multipart/form-data; boundary=' + boundary}


def check(result, area, name, condition, detail):
    result.append({'area': area, 'control': name, 'result': 'pass' if condition else 'fail', 'detail': detail})


def run(base, tests):
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def get(path, params=None):
        suffix = '?' + urllib.parse.urlencode(params) if params else ''
        return request(opener, base + path + suffix)

    s, b = get('/r1-fi-positive.php', {'page': 'r1-fi-canary.txt'})
    check(tests, 'R1', 'vulnerable_canary', s == 200 and 'VULNORA' in b, f'HTTP {s}, controlled canary')
    s, b = get('/r1-fi-secure.php', {'page': 'r1-fi-canary.txt'})
    check(tests, 'R1', 'secure_rejects', s in (400,403), f'HTTP {s}')

    s, b = get('/deser-vulnerable.php', {'data': 'O:16:"VulnoraLabCanary":0:{}'})
    check(tests, 'R4', 'vulnerable_wakeup', s == 200 and 'VULNORA_WAKEUP_LAB_ONLY' in b, f'HTTP {s}, bounded wakeup marker')
    s, b = get('/deser-secure.php', {'data': 'O:16:"VulnoraLabCanary":0:{}'})
    check(tests, 'R4', 'secure_no_wakeup', 'VULNORA_WAKEUP_LAB_ONLY' not in b, f'HTTP {s}')

    val = 'VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026'
    s, b = get('/command-vulnerable.php', {'input': val})
    check(tests, 'R5', 'vulnerable_bounded_shell', s == 200 and 'VULNORA_CMD_EXEC_2026' in b, f'HTTP {s}, fixed harmless command')
    s, b = get('/command-secure.php', {'input': val})
    check(tests, 'R5', 'secure_literal', s == 200 and '&& echo' in b and b.count('VULNORA_CMD_EXEC_2026') == 1, f'HTTP {s}, literal input')

    s, b = get('/sql-vulnerable.php', {'item': '1 AND 1=1'})
    if s == 503 and 'pdo_sqlite' in b:
        tests.append({'area':'R6','control':'sqlite_positive_negative','result':'blocked','detail':'Install PHP pdo_sqlite; fixture did not run'})
    else:
        positive = s == 200 and 'VULNORA_SQL_ROW_LAB' in b
        s0,b0 = get('/sql-vulnerable.php', {'item':'1 AND 1=2'})
        check(tests, 'R6', 'vulnerable_boolean', positive and 'VULNORA_SQL_ROW_LAB' not in b0, f'HTTP {s}/{s0}, true/false branches')
        ss,bs = get('/sql-secure.php', {'item':'1 AND 1=1'})
        check(tests, 'R6', 'secure_parameterized', ss == 200 and 'VULNORA_SQL_ROW_LAB' not in bs, f'HTTP {ss}')

    s,b = get('/traversal-vulnerable.php', {'file':'../r1-fi-canary.txt'})
    check(tests, 'R7', 'vulnerable_parent_path', s == 200 and 'VULNORA_R1_PAIRED_CANARY_2026_65' in b, f'HTTP {s}, owned marker')
    s,b = get('/traversal-secure.php', {'file':'../r1-fi-canary.txt'})
    check(tests, 'R7', 'secure_rejects', s == 403, f'HTTP {s}')

    s,b = get('/r8-session-fixture.php', {'action':'protected'})
    check(tests, 'R8', 'unauthenticated_denied', s == 401, f'HTTP {s}')
    s,b = request(opener, base + '/r8-session-fixture.php?action=login', b'lab=1', {'Content-Type':'application/x-www-form-urlencoded'})
    check(tests, 'R8', 'lab_login', s == 200 and 'LOGIN_SUCCESS' in b, f'HTTP {s}')
    s,b = get('/r8-session-fixture.php', {'action':'protected'})
    check(tests, 'R8', 'authenticated_allowed', s == 200 and 'AUTHORIZED_MARKER' in b, f'HTTP {s}')

    # R8 authorization-bypass positive and patched negative controls.
    # The same Alice session accesses only synthetic account documents.
    for variant in ('vulnerable', 'secure'):
        path = '/r8-authorization-' + variant + '.php'
        authz_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        def authz_get(params):
            return request(authz_opener, base + path + '?' + urllib.parse.urlencode(params))
        status, body = authz_get({'owner': 'bob'})
        check(tests, 'R8', variant + '_anonymous_denied', status == 401,
              f'HTTP {status}; anonymous Bob document denied')
        status, body = request(authz_opener, base + path + '?action=login', b'account=alice',
                               {'Content-Type': 'application/x-www-form-urlencoded'})
        check(tests, 'R8', variant + '_alice_login',
              status == 200 and body == 'VULNORA_R8_ALICE_LOGGED_IN', f'HTTP {status}')
        status, body = authz_get({'owner': 'alice'})
        check(tests, 'R8', variant + '_owner_allowed',
              status == 200 and body == 'VULNORA_R8_ALICE_PRIVATE_DUMMY_MARKER', f'HTTP {status}')
        status, body = authz_get({'owner': 'bob'})
        if variant == 'vulnerable':
            check(tests, 'R8', 'actual_bounded_authorization_bypass',
                  status == 200 and body == 'VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER',
                  f'HTTP {status}; Alice read Bob dummy document')
        else:
            check(tests, 'R8', 'patched_bob_access_denied',
                  status == 403 and 'VULNORA_R8_BOB_PRIVATE_DUMMY_MARKER' not in body,
                  f'HTTP {status}; cross-owner access denied')

    s,b = get('/phpinfo.php')
    check(tests, 'R9', 'phpinfo_exposed', s == 200 and 'PHP Version' in b, f'HTTP {s}, configuration page')
    s,b = get('/error-demo.php', {'show':'1'})
    check(tests, 'R9', 'owned_diagnostic_exposed', s == 200 and 'on line 12' in b, f'HTTP {s}, synthetic diagnostic only')

    data, headers = multipart()
    s,b = request(opener, base + '/upload-vulnerable/upload.php', data, headers)
    check(tests, 'R3', 'vulnerable_upload_accepted', s == 200 and 'UPLOAD_ACCEPTED' in b, f'HTTP {s}')
    s,b = get('/r3-proof.php')
    check(tests, 'R3', 'vulnerable_public_access', s == 200 and 'VULNORA_R3_INERT_ALLOWED' in b, f'HTTP {s}, harmless text')
    s,b = request(opener, base + '/upload-secure/upload.php', data, headers)
    check(tests, 'R3', 'secure_upload_rejected', s == 415, f'HTTP {s}')

    # Real PHP interpreter effect, not a string-storage or extension-only check.
    # Check pre-upload absence so a stale file can never count as a positive.
    script_url = '/upload-vulnerable/received/vulnora-r3-exec.php'
    s0,b0 = get(script_url)
    check(tests, 'R3', 'script_absent_before_upload', s0 == 404 and
          'VULNORA_R3_FIXED_PHP_EXECUTED' not in b0, f'HTTP {s0}')
    inert_php = "<?php echo 'VULNORA_R3_FIXED_PHP_EXECUTED';\n"
    executable, executable_headers = multipart_named('vulnora-r3-exec.php', inert_php)
    ss,bs = request(opener, base + '/upload-secure/upload.php', executable, executable_headers)
    check(tests, 'R3', 'secure_blocks_script_upload', ss in (400, 403, 415), f'HTTP {ss}')
    sa,ba = request(opener, base + '/upload-vulnerable/upload.php', executable, executable_headers)
    check(tests, 'R3', 'vulnerable_accepts_fixed_script', sa == 200 and
          'VULNORA_UPLOAD_ACCEPTED' in ba, f'HTTP {sa}')
    se,be = get(script_url)
    check(tests, 'R3', 'fixed_script_executed', se == 200 and
          be.strip() == 'VULNORA_R3_FIXED_PHP_EXECUTED' and '<?php' not in be,
          f'HTTP {se}, executed marker matched; not source retrieval')

    # Real PHP multipart handling and the session-progress configuration are
    # observed without memory exhaustion or any claim about the actual CVE.
    boundary = 'VULNORA_R2_BOUNDED_MULTIPART'
    multipart_r2 = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="probe"\r\n\r\nvulnora-r2\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="vulnora-r2.txt"\r\n'
        f'Content-Type: text/plain\r\n\r\nVULNORA_R2_INERT\r\n--{boundary}--\r\n'
    ).encode('ascii')
    sr, br = request(opener, base + '/r2-session-progress.php', multipart_r2,
                     {'Content-Type':'multipart/form-data; boundary=' + boundary})
    check(tests, 'R2', 'real_php_multipart_parsed',
          sr == 200 and 'R2 fixture processed inert multipart input' in br,
          f'HTTP {sr}; PHP parsed fixed inert multipart upload')
    sr, br = get('/r2-session-progress.php')
    check(tests, 'R2', 'missing_multipart_rejected', sr == 400,
          f'HTTP {sr}; absent multipart rejected')

    tests.append({'area':'R2','control':'real_runtime_cve' ,'result':'blocked',
                  'detail':'Requires separate pinned real PHP CGI/FPM runtime; no CVE exploitability claimed'})
    # This verifier proves a bounded authorization failure, not session hijacking.
    return tests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='vulnora-lab-controls.json')
    parser.add_argument('--php', default='php')
    args = parser.parse_args()
    if not LAB.is_dir():
        parser.error('Expected to be installed at lab/vulnora-validation/verify_lab.py inside Vulnora repository')
    with tempfile.TemporaryDirectory(prefix='vulnora-lab-') as work:
        docroot = pathlib.Path(work) / 'www'
        shutil.copytree(LAB, docroot, ignore=shutil.ignore_patterns('*.zip','*.log','*.bak','vulnora-validation','p368-coverage','r2cgi','r2fpm'))
        sock = socket.socket()
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]; sock.close()
        base=f'http://127.0.0.1:{port}'
        server=subprocess.Popen([args.php,'-S',f'127.0.0.1:{port}','-t',str(docroot)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(80):
                if server.poll() is not None: raise RuntimeError('PHP server exited before readiness')
                try:
                    with urllib.request.urlopen(base + '/index.php',timeout=.25): break
                except Exception: time.sleep(.1)
            else: raise RuntimeError('PHP localhost server did not start')
            tests=run(base,[])
        finally:
            server.terminate()
            try: server.wait(timeout=3)
            except subprocess.TimeoutExpired: server.kill();server.wait()
    results={'tool':'Vulnora controlled lab verifier','binding':'127.0.0.1 only',
             'checked':len(tests),'passed':sum(x['result']=='pass' for x in tests),
             'failed':sum(x['result']=='fail' for x in tests),
             'blocked':sum(x['result']=='blocked' for x in tests), 'controls':tests}
    out=pathlib.Path(args.output)
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(results,indent=2)+'\n',encoding='utf-8')
    for t in tests: print(f"{t['area']:>2} {t['result']:>7} {t['control']}: {t['detail']}")
    print(f"Summary: {results['passed']} passed, {results['failed']} failed, {results['blocked']} blocked; JSON: {out}")
    return 1 if results['failed'] else 0

if __name__ == '__main__': sys.exit(main())
