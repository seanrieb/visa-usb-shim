// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"crypt32.lib")
typedef int32_t VS;
typedef uint32_t U32;
typedef uint16_t U16;
typedef uintptr_t AS;
#define ERR ((VS)0xBFFF0000u)
#define INV ((VS)0xBFFF000Eu)
#define NF ((VS)0xBFFF0011u)
#define UNS ((VS)0xBFFF0067u)
#define MAX_DATA 1048576u
static SRWLOCK lock=SRWLOCK_INIT;
static SOCKET sock=INVALID_SOCKET;
static BOOL wsa_ready=FALSE, rm_open=FALSE, find_open=FALSE;
static char resources[64][256];
static U32 nresources, cursor;
typedef struct { U32 id,timeout,delay,write_delay,read_write_delay; ULONGLONG last,last_read; BOOL wrote,read_done; } Session;
static Session sessions[128];
static DWORD boot_delay=150, app_delay=0, boot_write_delay=250, boot_read_write_delay=250;
static Session *lookup(U32 id) {
    unsigned i; for(i=0;i<128;i++) if(id && sessions[i].id==id) return &sessions[i]; return NULL;
}
static void disconnect(void) {
    if(sock!=INVALID_SOCKET) closesocket(sock);
    sock=INVALID_SOCKET; rm_open=FALSE; find_open=FALSE;
    ZeroMemory(sessions,sizeof(sessions));
}
static BOOL connect_server(void) {
    WSADATA wd; struct sockaddr_in addr; char host[256]; DWORD port,timeout=60000;
    HMODULE self=NULL; char path[MAX_PATH],*slash; DWORD n;
    if(sock!=INVALID_SOCKET) return TRUE;
    if(!wsa_ready) { if(WSAStartup(MAKEWORD(2,2),&wd)) return FALSE; wsa_ready=TRUE; }
    if(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (LPCSTR)(const void *)&lock,&self)) return FALSE;
    n=GetModuleFileNameA(self,path,MAX_PATH);
    if(!n || n>=MAX_PATH) return FALSE;
    slash=strrchr(path,'\\'); if(!slash) return FALSE;
    slash[1]=0; if(strlen(path)+15>=MAX_PATH) return FALSE;
    strcat_s(path,MAX_PATH,"visa_proxy.ini");
    GetPrivateProfileStringA("Remote","Host","10.211.55.2",host,sizeof(host),path);
    port=GetPrivateProfileIntA("Remote","Port",5026,path);
    boot_delay=GetPrivateProfileIntA("USB","BootloaderReadDelayMs",25,path);
    app_delay=GetPrivateProfileIntA("USB","ApplicationReadDelayMs",0,path);
    boot_write_delay=GetPrivateProfileIntA("USB","BootloaderWriteDelayMs",250,path);
    boot_read_write_delay=GetPrivateProfileIntA("USB","BootloaderReadWriteDelayMs",250,path);
    if(port>65535 || !port || boot_delay>5000 || app_delay>5000 ||
        boot_write_delay>5000 || boot_read_write_delay>5000) return FALSE;
    ZeroMemory(&addr,sizeof(addr)); addr.sin_family=AF_INET; addr.sin_port=htons((u_short)port);
    if(InetPtonA(AF_INET,host,&addr.sin_addr)!=1) return FALSE;
    sock=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(sock==INVALID_SOCKET) return FALSE;
    setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,(const char*)&timeout,sizeof(timeout));
    setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,(const char*)&timeout,sizeof(timeout));
    if(connect(sock,(struct sockaddr*)&addr,sizeof(addr))==SOCKET_ERROR) {disconnect();return FALSE;}
    return TRUE;
}
/* Server uses compact JSON with ASCII keys. Only generated requests and
   known response fields are parsed; this is not a general JSON parser. */
static char *rpc(const char *request) {
    size_t len=strlen(request),sent=0,used=0,cap=4096; char *out,*tmp,c; int k;
    if(sock==INVALID_SOCKET) return NULL;
    while(sent<len) {k=send(sock,request+sent,(int)(len-sent),0);if(k<=0)goto fail;sent+=(size_t)k;}
    out=(char*)malloc(cap); if(!out)goto fail;
    for(;;) {
        k=recv(sock,&c,1,0); if(k!=1){free(out);goto fail;}
        if(c=='\n')break;
        if(used+1>=cap){if(cap>=4194304){free(out);goto fail;}cap*=2;tmp=(char*)realloc(out,cap);if(!tmp){free(out);goto fail;}out=tmp;}
        out[used++]=c;
    }
    out[used]=0;return out;
fail: disconnect();return NULL;
}
static const char *field(const char *s,const char *key) {
    char pat[80];const char *p;
    if(!s)return NULL;
    sprintf_s(pat,sizeof(pat),"\"%s\":",key);p=strstr(s,pat);
    return p?p+strlen(pat):NULL;
}
static VS status(const char *s) {const char *p=field(s,"status");return p?(VS)strtol(p,NULL,10):ERR;}
static U32 number(const char *s,const char *key) {const char *p=field(s,key);return p?(U32)strtoul(p,NULL,10):0;}
static void transfer_log(const char *op,U32 session,U32 count,U32 actual,VS st) {
    FILE *f=NULL;
    if(fopen_s(&f,"visa_remote_transfers.log","a")||!f)return;
    fprintf(f,"%llu tid=%lu %s session=%lu requested=%lu actual=%lu status=0x%08lX\n",
        (unsigned long long)GetTickCount64(),GetCurrentThreadId(),op,
        (unsigned long)session,(unsigned long)count,(unsigned long)actual,(unsigned long)(U32)st);
    fclose(f);
}
static void wait_since(ULONGLONG last,DWORD delay) {
    ULONGLONG elapsed=GetTickCount64()-last;
    if(elapsed<delay) Sleep((DWORD)(delay-elapsed));
}
static VS simple(const char *op,U32 session) {
    char q[128],*r;VS st;
    sprintf_s(q,sizeof(q),"{\"op\":\"%s\",\"session\":%lu}\n",op,(unsigned long)session);
    r=rpc(q);st=status(r);free(r);return st;
}
VS WINAPI viOpenDefaultRM(U32 *rm) {
    VS st=ERR;if(!rm)return INV;*rm=0;
    AcquireSRWLockExclusive(&lock);
    if(connect_server()){rm_open=TRUE;*rm=1;st=0;}
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viFindRsrc(U32 rm,const char *expr,U32 *list,U32 *count,char *desc) {
    char *r;const char *p,*end;VS st=ERR;
    if(rm!=1||!list||!count||!desc||!expr)return INV;
    *list=0;*count=0;desc[0]=0;
    AcquireSRWLockExclusive(&lock);
    if(!rm_open){st=INV;goto done;}
    r=rpc("{\"op\":\"list\"}\n");st=status(r);
    nresources=0;cursor=0;find_open=FALSE;
    if(st>=0 && (p=field(r,"resources")) && *p++=='['){
        while(*p=='"' && nresources<64){
            p++;end=strchr(p,'"');if(!end||end-p>=256)break;
            memcpy(resources[nresources],p,(size_t)(end-p));resources[nresources++][end-p]=0;
            p=end+1;if(*p==',')p++;else break;
        }
        if(nresources){*list=0x7ffffffe;*count=nresources;strcpy_s(desc,256,resources[0]);cursor=1;find_open=TRUE;}
        else st=NF;
    }
    free(r);
done:ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viFindNext(U32 list,char *desc) {
    VS st=NF;if(!desc)return INV;desc[0]=0;
    AcquireSRWLockExclusive(&lock);
    if(list!=0x7ffffffe||!find_open)st=INV;
    else if(cursor<nresources){strcpy_s(desc,256,resources[cursor++]);st=0;}
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viOpen(U32 rm,const char *name,U32 mode,U32 timeout,U32 *session) {
    char q[512],*r;VS st=ERR;unsigned i;const char *p;
    (void)timeout;if(!session||!name||rm!=1||mode!=0)return INV;*session=0;
    if(strlen(name)>255)return INV;
    for(p=name;*p;p++)if((unsigned char)*p<32||*p=='"'||*p=='\\')return INV;
    AcquireSRWLockExclusive(&lock);
    if(!rm_open){st=INV;goto done;}
    for(i=0;i<128;i++)if(!sessions[i].id)break;
    if(i==128)goto done;
    sprintf_s(q,sizeof(q),"{\"op\":\"open\",\"resource\":\"%s\"}\n",name);
    r=rpc(q);st=status(r);
    if(st>=0){U32 id=number(r,"session");if(!id)st=ERR;else{
        BOOL boot=(strstr(name,"1155::30016")!=NULL || strstr(name,"0x0483::0x7540")!=NULL);
        ZeroMemory(&sessions[i],sizeof(sessions[i]));
        sessions[i].id=id;sessions[i].timeout=number(r,"timeout");
        if(!sessions[i].timeout)sessions[i].timeout=5000;
        sessions[i].delay=boot?boot_delay:app_delay;
        sessions[i].write_delay=boot?boot_write_delay:0;
        sessions[i].read_write_delay=boot?boot_read_write_delay:0;
        *session=id;}}
    free(r);
done:ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viClose(U32 session) {
    VS st=INV;Session *s;
    AcquireSRWLockExclusive(&lock);
    if(session==1&&rm_open){disconnect();st=0;}
    else if(session==0x7ffffffe&&find_open){find_open=FALSE;st=0;}
    else if((s=lookup(session))!=NULL){st=simple("close",session);if(st>=0)ZeroMemory(s,sizeof(*s));}
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viWrite(U32 session,const unsigned char *buf,U32 count,U32 *actual) {
    DWORD n=0;char *b=NULL,*q=NULL,*r;VS st=ERR;Session *s;
    if(actual)*actual=0;if(!buf||!count||count>MAX_DATA)return INV;
    if(!CryptBinaryToStringA(buf,count,CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,NULL,&n))return ERR;
    b=(char*)malloc(n);q=(char*)malloc((size_t)n+128);
    if(!b||!q||!CryptBinaryToStringA(buf,count,CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,b,&n))goto done;
    sprintf_s(q,(size_t)n+128,"{\"op\":\"write\",\"session\":%lu,\"data\":\"%s\"}\n",(unsigned long)session,b);
    AcquireSRWLockExclusive(&lock);
    s=lookup(session);
    if(!s)st=INV;else{
        if(s->wrote)wait_since(s->last,s->write_delay);
        if(s->read_done)wait_since(s->last_read,s->read_write_delay);
        r=rpc(q);st=status(r);
        if(st>=0 && actual)*actual=number(r,"actual");
        if(sock!=INVALID_SOCKET){s->last=GetTickCount64();s->wrote=TRUE;}
        free(r);
    }
    transfer_log("write",session,count,actual?*actual:0,st);
    ReleaseSRWLockExclusive(&lock);
done:free(b);free(q);return st;
}
VS WINAPI viRead(U32 session,unsigned char *buf,U32 count,U32 *actual) {
    char q[128],*r;const char *p,*end;DWORD n;VS st=ERR;Session *s;ULONGLONG elapsed;
    if(actual)*actual=0;if(!buf||!count||count>MAX_DATA)return INV;
    AcquireSRWLockExclusive(&lock);
    s=lookup(session);if(!s){st=INV;goto done;}
    if(s->wrote){elapsed=GetTickCount64()-s->last;if(elapsed<s->delay)Sleep((DWORD)(s->delay-elapsed));}
    sprintf_s(q,sizeof(q),"{\"op\":\"read\",\"session\":%lu,\"count\":%lu}\n",(unsigned long)session,(unsigned long)count);
    r=rpc(q);st=status(r);
    if(st>=0){p=field(r,"data");n=count;
        if(!p||*p++!='"'||!(end=strchr(p,'"')))st=ERR;
        else if(end==p){if(actual)*actual=0;}
        else if(!CryptStringToBinaryA(p,(DWORD)(end-p),CRYPT_STRING_BASE64,buf,&n,NULL,NULL))st=ERR;
        else if(n!=number(r,"actual"))st=ERR;
        else if(actual)*actual=n;
    }
    if(sock!=INVALID_SOCKET){s->last_read=GetTickCount64();s->read_done=TRUE;}
    free(r);
done:transfer_log("read",session,count,actual?*actual:0,st);
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viClear(U32 session) {
    VS st;AcquireSRWLockExclusive(&lock);st=lookup(session)?simple("clear",session):INV;ReleaseSRWLockExclusive(&lock);return st;
}
static void diagnostic(const char *op,const char *fmt,U32 attr);
VS WINAPI viSetAttribute(U32 session,U32 attr,AS value) {
    char q[128],*r;VS st=UNS;Session *s;
    AcquireSRWLockExclusive(&lock);s=lookup(session);
    if(!s)st=INV;
    else if(attr==0x3fff001a && value<=15000){
        sprintf_s(q,sizeof(q),"{\"op\":\"timeout\",\"session\":%lu,\"value\":%lu}\n",(unsigned long)session,(unsigned long)value);
        r=rpc(q);st=status(r);free(r);if(st>=0)s->timeout=(U32)value;
    }
    if(st==UNS)diagnostic("unsupported set attribute",NULL,attr);
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viGetAttribute(U32 session,U32 attr,void *value) {
    VS st=UNS;Session *s;if(!value)return INV;
    AcquireSRWLockExclusive(&lock);s=lookup(session);
    if(!s)st=INV;else if(attr==0x3fff001a){*(U32*)value=s->timeout;st=0;}
    if(st==UNS)diagnostic("unsupported get attribute",NULL,attr);
    ReleaseSRWLockExclusive(&lock);return st;
}
VS WINAPI viParseRsrc(U32 rm,const char *name,U16 *type,U16 *number_out) {
    if(rm!=1||!name||!type||!number_out||strncmp(name,"USB0::",6))return INV;
    *type=7;*number_out=0;return 0;
}
/* Compatibility subset: literal commands, %s substitution, and VISA %t
   text input. A bare %t has no destination-size argument in the legacy API.
   Limit its response to 127 bytes; caller must supply sufficient storage. */
static void diagnostic(const char *op,const char *fmt,U32 attr) {
    FILE *f=NULL;
    if(fopen_s(&f,"visa_remote_diagnostics.log","a")||!f)return;
    fprintf(f,"%llu %s attr=0x%08lX format=%s\n",
        (unsigned long long)GetTickCount64(),op,(unsigned long)attr,fmt?fmt:"");
    fclose(f);
}
#define FMT_ERR ((VS)0xBFFF003Fu)
VS WINAPI viVPrintf(U32 session,const char *format,va_list args) {
    char buf[4096]; const char *p; int n; U32 actual=0; VS st;
    if(!format)return INV;
    for(p=format;*p;p++)if(*p=='%'){
        ++p;
        if(!*p || (*p!='%' && *p!='s' && *p!='d' && *p!='u' && *p!='x' && *p!='f' && *p!='g')){
            diagnostic("unsupported printf",format,0);return FMT_ERR;
        }
    }
    n=vsnprintf(buf,sizeof(buf),format,args);
    if(n<=0 || n>=(int)sizeof(buf))return FMT_ERR;
    st=viWrite(session,(const unsigned char*)buf,(U32)n,&actual);
    if(st>=0 && actual!=(U32)n)return ERR;
    return st;
}
VS WINAPI viVScanf(U32 session,const char *format,va_list args) {
    unsigned char buf[128]; char *dst; U32 actual=0, limit=127; VS st;
    if(!format)return INV;
    if(strcmp(format,"%t") && strcmp(format,"%t\n")){
        diagnostic("unsupported scanf",format,0);return FMT_ERR;
    }
    dst=va_arg(args,char*);
    if(!dst)return INV;
    st=viRead(session,buf,limit,&actual);
    if(st<0)return st;
    if(actual>=limit || memchr(buf,0,actual))return FMT_ERR;
    memcpy(dst,buf,actual);
    dst[actual]=0;
    return st;
}
VS __cdecl viPrintf(U32 session,const char *format,...) {
    VS st;va_list args;va_start(args,format);st=viVPrintf(session,format,args);va_end(args);return st;
}
VS __cdecl viScanf(U32 session,const char *format,...) {
    VS st;va_list args;va_start(args,format);st=viVScanf(session,format,args);va_end(args);return st;
}
