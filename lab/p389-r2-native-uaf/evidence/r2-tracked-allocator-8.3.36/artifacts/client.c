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
