#!/bin/sh
# Controlled local FPM regression probe: no commands, no network, one PHP worker.
set -u
cd /opt/php || exit 21
mkdir -p /opt/php/r2direct /opt/php/r2direct/sessions
chmod 777 /opt/php/r2direct/sessions
cat > /opt/php/r2direct/fpm.conf <<'FPM'
[global]
error_log = /opt/php/r2direct/fpm.log
log_level = notice
log_limit = 4096
daemonize = no
[probe]
listen = /opt/php/r2direct/fpm.sock
listen.mode = 0666
pm = static
pm.max_children = 1
catch_workers_output = yes
decorate_workers_output = no
user = www-data
group = www-data
clear_env = no
php_admin_value[session.save_path] = /opt/php/r2direct/sessions
php_admin_flag[display_errors] = off
php_admin_flag[log_errors] = on
php_admin_value[error_log] = /opt/php/r2direct/php-error.log
FPM
cat > /opt/php/r2direct/probe.php <<'PHP'
<?php
$mode = $_GET['mode'] ?? '';
function r2stage(string $stage): void {
    // Lab-only lifecycle markers; no cookies, payload data or HTTP bodies stored.
    file_put_contents('/opt/php/r2direct/sessions/lifecycle.log', $stage . "\n", FILE_APPEND | LOCK_EX);
}
if ($mode === 'identity') { r2stage('allocator_identity_zend=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC')) . ' tracked=' . (getenv('USE_TRACKED_ALLOC') === false ? 'unset' : getenv('USE_TRACKED_ALLOC'))); echo 'worker=' . getmypid(); return; }
if ($mode === 'consumer') {
    // Source-supported alternate path: do NOT call any session API here.
    // Observe the session module's ordinary request shutdown instead.
    r2stage('consumer_no_session_api');
    r2stage('allocator_consumer_zend=' . (getenv('USE_ZEND_ALLOC') === false ? 'unset' : getenv('USE_ZEND_ALLOC')) . ' tracked=' . (getenv('USE_TRACKED_ALLOC') === false ? 'unset' : getenv('USE_TRACKED_ALLOC')));
    echo 'consumer_worker=' . getmypid();
    return;
}
if ($mode !== 'producer') { echo 'not_requested'; return; }
r2stage('producer_enter');
class R2ShutdownStream {
    public $context;
    private $file;
    public function stream_open($path, $mode, $options, &$opened_path) {
        r2stage('stream_open');
        $this->file = fopen('/dev/null', 'w');
        return true;
    }
    public function stream_write($data) { return strlen($data); }
    public function stream_close() {
        r2stage('stream_close_enter');
        trigger_error('controlled session shutdown bailout', E_USER_ERROR);
    }
}
stream_wrapper_register('r2-shutdown', R2ShutdownStream::class);
session_id('r2producer' . getmypid());
session_start();
r2stage('producer_session_started');
register_shutdown_function(static function (): void { r2stage('producer_shutdown_callback'); });
$_SESSION['stream'] = fopen('r2-shutdown://session', 'w');
unset($_SESSION);
r2stage('producer_unset_session');
echo 'producer_worker=' . getmypid();
fastcgi_finish_request();
r2stage('producer_after_fastcgi_finish');
PHP
cat > /opt/php/r2direct/client.c <<'FASTCGI_C'
/* Local, uninstrumented FastCGI transport for an ASan-instrumented FPM worker.
 * Only connects to an in-container Unix socket; no remote networking. */
#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

static const char socket_path[] = "/opt/php/r2direct/fpm.sock";
static const char script_path[] = "/opt/php/r2direct/probe.php";

static int send_all(int fd, const void *data, size_t len) {
    const unsigned char *p=data;
    while (len) { ssize_t n=send(fd,p,len,MSG_NOSIGNAL); if(n<=0)return 0; p+=n;len-=(size_t)n; }
    return 1;
}
static int recv_all(int fd, void *data, size_t len) {
    unsigned char *p=data;
    while (len) { ssize_t n=recv(fd,p,len,0); if(n<=0)return 0; p+=n;len-=(size_t)n; }
    return 1;
}
static int record(int fd, unsigned char type,const void *body,size_t len) {
    if(len>65535)return 0;
    unsigned char h[8]={1,type,0,1,(unsigned char)(len>>8),(unsigned char)len,0,0};
    return send_all(fd,h,sizeof(h)) && (!len || send_all(fd,body,len));
}
static int append_nv(unsigned char *buffer,size_t cap,size_t *pos,const char *name,const char *value) {
    size_t n=strlen(name),v=strlen(value);
    if(n>127||v>127||*pos+n+v+2>cap)return 0;
    buffer[(*pos)++]=(unsigned char)n;
    buffer[(*pos)++]=(unsigned char)v;
    memcpy(buffer+*pos,name,n);*pos+=n;
    memcpy(buffer+*pos,value,v);*pos+=v;
    return 1;
}
static void emit(const char *mode,int ok,const char *response,const char *reason) {
    char clean[161]={0};size_t i=0;
    /* Only extract a strictly bounded ASCII worker-PID marker. */
    for(;response[i]&&i<160;i++) {
        unsigned char c=(unsigned char)response[i];
        if(c=='"'||c=='\\'||c<32||c>126)break;
        clean[i]=(char)c;
    }
    printf("%s {\"ok\":%s,\"response\":\"%s\",\"reason\":\"%s\"}\n",
        mode,ok?"true":"false",clean,reason);
    fflush(stdout);
}
static int request(const char *mode,const char *label) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0){emit(label,0,"","socket_failed");return 0;}
    struct timeval tv={3,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    struct sockaddr_un addr={0};addr.sun_family=AF_UNIX;
    memcpy(addr.sun_path,socket_path,sizeof(socket_path));
    if(connect(fd,(struct sockaddr*)&addr,sizeof(addr))!=0){close(fd);emit(label,0,"","connect_failed");return 0;}
    const unsigned char begin[8]={0,1,0,0,0,0,0,0};
    unsigned char params[512];size_t plen=0;
    char query[64];snprintf(query,sizeof(query),"mode=%s",mode);
    int valid=append_nv(params,sizeof(params),&plen,"SCRIPT_FILENAME",script_path)
         && append_nv(params,sizeof(params),&plen,"REQUEST_METHOD","GET")
         && append_nv(params,sizeof(params),&plen,"QUERY_STRING",query)
         && append_nv(params,sizeof(params),&plen,"SCRIPT_NAME","/probe.php")
         && append_nv(params,sizeof(params),&plen,"SERVER_PROTOCOL","HTTP/1.1")
         && append_nv(params,sizeof(params),&plen,"GATEWAY_INTERFACE","CGI/1.1")
         && append_nv(params,sizeof(params),&plen,"SERVER_SOFTWARE","local-probe");
    if(!valid||!record(fd,1,begin,sizeof(begin))||!record(fd,4,params,plen)
       ||!record(fd,4,"",0)||!record(fd,5,"",0)){
       close(fd);emit(label,0,"","send_failed");return 0;
    }
    char data[8193]={0};size_t used=0;int ended=0;
    const char *reason="incomplete_record";
    for(int j=0;j<120;j++) {
        unsigned char header[8];
        if(!recv_all(fd,header,sizeof(header)))break;
        if(header[0]!=1||header[2]!=0||header[3]!=1){reason="invalid_header";break;}
        size_t len=((size_t)header[4]<<8)|header[5];
        if(len>16384){reason="oversized_record";break;}
        unsigned char frame[16384];
        if(len&&!recv_all(fd,frame,len))break;
        unsigned char discard[256];
        if(header[6]&&!recv_all(fd,discard,header[6]))break;
        if(header[1]==6&&len){
            if(used+len>8192){reason="response_too_large";break;}
            memcpy(data+used,frame,len);used+=len;data[used]='\0';
        }
        if(header[1]==3){ended=1;reason="";break;}
    }
    close(fd);
    const char *payload=strstr(data,"\r\n\r\n");
    payload=payload?payload+4:data;
    emit(label,ended,payload,reason);
    return ended;
}
int main(void) {
    int ok=1;
    if(!request("identity","IDENTITY"))ok=0;
    if(!request("producer","PRODUCER"))ok=0;
    if(!request("consumer","CONSUMER"))ok=0;
    return ok?0:2;
}
FASTCGI_C

export ASAN_OPTIONS='detect_leaks=0:abort_on_error=1:halt_on_error=1:handle_segv=0:log_path=/opt/php/r2direct/sessions/asan:print_stacktrace=1'
export LIBC_FATAL_STDERR_=1
export TEST_FPM_RUN_AS_ROOT=1
out=/opt/php/r2direct/fpm-output.txt
: > "$out"
# Direct-FPM is the proven working path. Do not launch a separate ASan
# php-fpm -t process: it has intermittently SIGSEGV'd before any probe request,
# and the FPM master will validate the same config when started below.
printf 'phase=fpm_direct_start_no_separate_config_process\n'
(
  ulimit -f 128 2>/dev/null || true
  exec timeout -k 1s 10s /opt/php/sapi/fpm/php-fpm -F -O -R -y /opt/php/r2direct/fpm.conf
) >> "$out" 2>&1 &
fpm_pid=$!
cleanup() { kill "$fpm_pid" 2>/dev/null || true; wait "$fpm_pid" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
ready=0; i=0
while [ "$i" -lt 20 ]; do
  if [ -S /opt/php/r2direct/fpm.sock ]; then ready=1; break; fi
  if ! kill -0 "$fpm_pid" 2>/dev/null; then break; fi
  sleep .2; i=$((i+1))
done
if [ "$ready" -ne 1 ]; then
  echo FPM_START_FAIL
  head -c 1000 "$out"
  exit 23
fi
echo FPM_START_PASS
printf 'phase=one_worker_three_requests\n'
# The worker remains ASan-instrumented; the FastCGI transport must not be.
# Build it from the existing compiler in the image, with no PHP rebuild.
if ! cc -std=c11 -O0 -fno-pie -no-pie -Wall -Wextra -Werror \
    /opt/php/r2direct/client.c -o /opt/php/r2direct/fcgi-client; then
  echo FCGI_CLIENT_BUILD_FAIL
  exit 26
fi
timeout -k 1s 9s /opt/php/r2direct/fcgi-client > /opt/php/r2direct/requests.txt 2>&1
rc=$?
echo "CLIENT_EXIT=$rc"
head -c 2000 /opt/php/r2direct/requests.txt
# Bounded captured worker stderr, with PHP-FPM child exit and any fatal reason.
printf '\nWORKER_DIAGNOSTIC_TAIL_BEGIN\n'
tail -c 8192 "$out" 2>/dev/null || true
printf '\nWORKER_DIAGNOSTIC_TAIL_END\n'
if [ -f /opt/php/r2direct/php-error.log ]; then
  printf 'PHP_ERROR_TAIL_BEGIN\n'
  tail -c 2048 /opt/php/r2direct/php-error.log || true
  printf '\nPHP_ERROR_TAIL_END\n'
fi
printf 'PRODUCER_LIFECYCLE_BEGIN\n'
if [ -f /opt/php/r2direct/sessions/lifecycle.log ]; then
  head -n 24 /opt/php/r2direct/sessions/lifecycle.log
else
  printf 'lifecycle_log_missing\n'
fi
printf 'PRODUCER_LIFECYCLE_END\n'
if [ "$rc" -ne 0 ]; then exit 24; fi
if ! grep -q '^IDENTITY.*"ok":true' /opt/php/r2direct/requests.txt; then exit 25; fi
echo 'PROBE_COMPLETED_REVIEW_ASAN_AND_WORKER_ID'
exit 0
