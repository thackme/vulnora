#!/bin/sh
# Runs only prerequisite checks. No PHP UAF producer/consumer trigger.
set -u
export ASAN_OPTIONS='detect_leaks=0:abort_on_error=1:halt_on_error=1:log_path=/opt/php/r2asan/php'
export TEST_FPM_RUN_AS_ROOT=1
mkdir -p /opt/php/r2asan
printf 'phase=php_cli\n'
timeout -k 2s 8s /opt/php/sapi/cli/php -v > /tmp/r2-cli.txt 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then echo "PHP_CLI_FAIL exit=$rc"; head -c 1000 /tmp/r2-cli.txt; exit 11; fi
echo PHP_CLI_PASS
# Tiny deliberate memory-safety self-test for verifying sanitizer diagnostics.
# This is separate from PHP and is NOT CVE evidence.
cat > /tmp/r2-asan-canary.c <<'C'
#include <stdlib.h>
__attribute__((noinline)) static int read_freed(volatile char *p) { return p[0]; }
int main(void) {
    char *p = (char *)malloc(8);
    if (!p) return 3;
    p[0] = 'X';
    free(p);
    return read_freed((volatile char *)p);
}
C
printf 'phase=asan_canary_nopie\n'
cc -g -O0 -fno-pie -no-pie -fno-omit-frame-pointer -fsanitize=address /tmp/r2-asan-canary.c -o /opt/php/r2-asan-canary || { echo CANARY_COMPILE_FAIL; exit 12; }
ASAN_OPTIONS='detect_leaks=0:abort_on_error=1:halt_on_error=1:log_path=/opt/php/r2asan/canary' timeout -k 2s 6s /opt/php/r2-asan-canary > /tmp/r2-canary.txt 2>&1
rc=$?
if grep -l 'ERROR: AddressSanitizer: heap-use-after-free' /opt/php/r2asan/canary.* >/dev/null 2>&1; then
  echo ASAN_CANARY_PASS
else
  echo "ASAN_CANARY_FAIL exit=$rc";
  echo 'ASAN_CANARY_DIAGNOSTIC_FILES:'
  ls -l /opt/php/r2asan 2>/dev/null | head -n 8
  head -c 1200 /tmp/r2-canary.txt
  exit 13
fi
printf 'phase=fpm_direct_config\n'
cat > /opt/php/r2-fpm-smoke.conf <<'FPM'
[global]
error_log = /opt/php/r2asan/fpm-master.log
log_level = notice
daemonize = no
[smoke]
listen = /opt/php/r2asan/fpm.sock
listen.mode = 0666
pm = static
pm.max_children = 1
user = www-data
group = www-data
clear_env = no
FPM
printf '<?php echo "FPM_BASELINE_OK"; ?>\n' > /opt/php/r2-fpm-smoke.php
fpm_out=/opt/php/r2asan/fpm-smoke-output.txt
fpm_exit=/opt/php/r2asan/fpm-smoke-exit.txt
: > "$fpm_out"
export ASAN_OPTIONS='detect_leaks=0:abort_on_error=1:halt_on_error=1:handle_segv=0:log_path=/opt/php/r2asan/fpm'
# Check config independently. Do not treat a CLI or PHPT runner crash as an FPM crash.
timeout -k 1s 4s /opt/php/sapi/fpm/php-fpm -t -y /opt/php/r2-fpm-smoke.conf >> "$fpm_out" 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then
  printf '%s\n' "$rc" > "$fpm_exit"
  echo "FPM_CONFIG_FAIL exit=$rc"; head -c 800 "$fpm_out"; exit 14
fi
echo FPM_CONFIG_PASS
# PHP-FPM launch is independent of PHP's run-tests.php PHPT harness.
# A strict output cap protects host storage even if an instrumented runtime loops.
(
  ulimit -f 128 2>/dev/null || true
  exec timeout -k 1s 9s /opt/php/sapi/fpm/php-fpm -F -O -R -y /opt/php/r2-fpm-smoke.conf
) >> "$fpm_out" 2>&1 &
fpm_pid=$!
cleanup_fpm() {
  kill "$fpm_pid" 2>/dev/null || true
  wait "$fpm_pid" 2>/dev/null || true
}
trap cleanup_fpm EXIT INT TERM
ready=0
i=0
while [ "$i" -lt 15 ]; do
  if [ -S /opt/php/r2asan/fpm.sock ]; then ready=1; break; fi
  if ! kill -0 "$fpm_pid" 2>/dev/null; then break; fi
  sleep 0.2
  i=$((i+1))
done
if [ "$ready" -ne 1 ]; then
  wait "$fpm_pid" 2>/dev/null
  rc=$?
  printf '%s\n' "$rc" > "$fpm_exit"
  echo "FPM_START_FAIL exit=$rc"; head -c 1000 "$fpm_out"; exit 14
fi
echo FPM_START_PASS
# One minimal FastCGI request over an isolated Unix socket; no network access.
cat > /opt/php/r2-fastcgi-client.php <<'PHP'
<?php
function rec(int $type, string $data, int $rid=1): string {
    return pack('CCnnCC', 1, $type, $rid, strlen($data), 0, 0) . $data;
}
function nv(string $name, string $value): string {
    $a=strlen($name); $b=strlen($value);
    $len=function($n) { return $n<128 ? chr($n) : pack('N', $n|0x80000000); };
    return $len($a).$len($b).$name.$value;
}
$s=@stream_socket_client('unix:///opt/php/r2asan/fpm.sock', $errno, $errstr, 2);
if (!$s) { fwrite(STDERR, "FPM_SOCKET_CONNECT_FAIL $errstr\n"); exit(41); }
stream_set_timeout($s, 3);
$params=nv('SCRIPT_FILENAME','/opt/php/r2-fpm-smoke.php')
       .nv('REQUEST_METHOD','GET').nv('SCRIPT_NAME','/r2-fpm-smoke.php')
       .nv('SERVER_PROTOCOL','HTTP/1.1').nv('GATEWAY_INTERFACE','CGI/1.1')
       .nv('SERVER_SOFTWARE','vulnora-local-smoke');
fwrite($s,rec(1,pack('nC',1,0).str_repeat("\0",5)).rec(4,$params).rec(4,'').rec(5,''));
$body=''; $ended=false;
while (!feof($s)) {
    $hdr=''; while (strlen($hdr)<8 && !feof($s)) { $chunk=fread($s,8-strlen($hdr)); if ($chunk===false||$chunk==='') break; $hdr.=$chunk; }
    if (strlen($hdr)!==8) break;
    $h=unpack('Cversion/Ctype/nid/nlength/Cpadding/Creserved',$hdr);
    $content=''; while(strlen($content)<$h['length']) { $chunk=fread($s,$h['length']-strlen($content)); if ($chunk===false||$chunk==='') break; $content.=$chunk; }
    if ($h['type']===6) $body.=$content;
    if ($h['padding']) fread($s,$h['padding']);
    if ($h['type']===3) { $ended=true; break; }
    if (strlen($body)>8192) break;
}
fclose($s);
if (!$ended||strpos($body,'FPM_BASELINE_OK')===false) { fwrite(STDERR,"FPM_RESPONSE_FAIL ended=".($ended?'1':'0')." bytes=".strlen($body)."\n"); exit(42); }
echo "FPM_REQUEST_PASS\n";
PHP
timeout -k 1s 5s /opt/php/sapi/cli/php /opt/php/r2-fastcgi-client.php >> "$fpm_out" 2>&1
rc=$?
printf '%s\n' "$rc" > "$fpm_exit"
if [ "$rc" -eq 0 ] && grep -q FPM_REQUEST_PASS "$fpm_out"; then
  echo FPM_SMOKE_PASS
  exit 0
fi
echo "FPM_REQUEST_FAIL exit=$rc"
head -c 1200 "$fpm_out"
exit 14
