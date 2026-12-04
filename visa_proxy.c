// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <wchar.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>

typedef int32_t VS;
typedef uint32_t U32;
typedef uint16_t U16;
typedef uintptr_t AS;
#define ERR ((VS)0xBFFF0000u)
static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
static HMODULE real;
static SRWLOCK lock = SRWLOCK_INIT;
static LARGE_INTEGER freq;
static DWORD read_ms = 150, write_ms = 0, logging = 1, enabled = 1;
static wchar_t log_path[MAX_PATH], capture_path[MAX_PATH];
static DWORD capture_enabled=0, read_ms2=150;
static char resource_prefix2[256]="USB0::0xF4EC::0x1430::";
static DWORD clear_find_end = 1;
static char resource_prefix[256] = "USB0::0x0483::0x7540::";
typedef struct { U32 session, rm; BOOL used, wrote; DWORD delay; LONGLONG last; } Entry;
static Entry entries[128];

static Entry *lookup(U32 session) {
    unsigned i;
    for (i=0;i<128;i++) if(entries[i].used && entries[i].session==session) return &entries[i];
    return NULL;
}
static void log_event(const char *op,U32 session,U32 count,VS status,double wait) {
    FILE *f=NULL;
    if (!logging || !log_path[0]) return;
    if (_wfopen_s(&f,log_path,L"a") || !f) return;
    fprintf(f,"%llu tid=%lu %s session=%lu count=%lu status=0x%08lX wait_ms=%.3f\n",
        (unsigned long long)GetTickCount64(),(unsigned long)GetCurrentThreadId(),op,
        (unsigned long)session,(unsigned long)count,(unsigned long)(U32)status,wait);
    fclose(f);
}
/* Lossless raw VISA capture; formatted calls record format only.
   One append-only file per process. Never publish captured firmware or serials. */
static void capture_event(const char *op,U32 session,U32 requested,VS status,
                          const U32 *actual,const unsigned char *data,U32 length,
                          const char *detail,LONGLONG start) {
    FILE *f=NULL; LARGE_INTEGER end; U32 i;
    if(!capture_enabled || !capture_path[0]) return;
    QueryPerformanceCounter(&end);
    if(_wfopen_s(&f,capture_path,L"a") || !f) return;
    fprintf(f,"qpc=%lld end=%lld freq=%lld pid=%lu tid=%lu op=%s session=%lu requested=%lu status=%08lX actual=",
        (long long)start,(long long)end.QuadPart,(long long)freq.QuadPart,
        GetCurrentProcessId(),GetCurrentThreadId(),op,(unsigned long)session,
        (unsigned long)requested,(unsigned long)(U32)status);
    if(actual && status>=0) fprintf(f,"%lu",(unsigned long)*actual);
    else fputs("unknown",f);
    fputs(" detail_hex=",f);
    if(detail) for(;*detail;detail++) fprintf(f,"%02x",(unsigned char)*detail);
    fputs(" data_hex=",f);
    if(data) for(i=0;i<length;i++) fprintf(f,"%02x",data[i]);
    fputc('\n',f);
    if(ferror(f)) OutputDebugStringA("VISA capture write failed\n");
    if(fclose(f)) OutputDebugStringA("VISA capture close failed\n");
}
static LONGLONG capture_now(void) {
    LARGE_INTEGER v={0}; QueryPerformanceCounter(&v); return v.QuadPart;
}
static double pace(Entry *e,DWORD ms) {
    LARGE_INTEGER start, now;
    double remain;
    if (!e || !e->wrote || !ms || !freq.QuadPart) return 0;
    QueryPerformanceCounter(&start);
    now=start;
    for (;;) {
        remain=(double)ms - (double)(now.QuadPart-e->last)*1000.0/(double)freq.QuadPart;
        if (remain<=0) break;
        Sleep((DWORD)remain+1);
        QueryPerformanceCounter(&now);
    }
    return (double)(now.QuadPart-start.QuadPart)*1000.0/(double)freq.QuadPart;
}
static void config(void) {
    HMODULE self=NULL;
    wchar_t path[MAX_PATH], *slash, prefix[256];
    DWORD n;
    QueryPerformanceFrequency(&freq);
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
          GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCWSTR)(const void *)&lock,&self)) return;
    n=GetModuleFileNameW(self,path,MAX_PATH);
    if (!n || n>=MAX_PATH) return;
    slash=wcsrchr(path,L'\\');
    if (!slash) return;
    slash[1]=0;
    if (wcslen(path)+20>=MAX_PATH) return;
    wcscpy_s(log_path,MAX_PATH,path);
    wcscat_s(log_path,MAX_PATH,L"visa_proxy.log");
    if(swprintf_s(capture_path,MAX_PATH,L"%lsvisa_capture_%lu.log",path,GetCurrentProcessId())<0)
        capture_path[0]=0;
    wcscat_s(path,MAX_PATH,L"visa_proxy.ini");
    capture_enabled=GetPrivateProfileIntW(L"Capture",L"Enabled",0,path);
    read_ms2=GetPrivateProfileIntW(L"USB",L"MinimumWriteReadDelayMs2",150,path);
    if(read_ms2>5000) read_ms2=150;
    n=GetPrivateProfileStringW(L"USB",L"ResourcePrefix2",L"USB0::0xF4EC::0x1430::",prefix,256,path);
    if(!n || n>=255 || !WideCharToMultiByte(CP_UTF8,0,prefix,-1,resource_prefix2,256,NULL,NULL))
        resource_prefix2[0]=0;
    enabled=GetPrivateProfileIntW(L"USB",L"Enabled",1,path);
    read_ms=GetPrivateProfileIntW(L"USB",L"MinimumWriteReadDelayMs",150,path);
    write_ms=GetPrivateProfileIntW(L"USB",L"MinimumWriteWriteDelayMs",0,path);
    clear_find_end=GetPrivateProfileIntW(L"Legacy",L"ClearFindNextOnEnd",1,path);
    logging=GetPrivateProfileIntW(L"General",L"Logging",1,path);
    n=GetPrivateProfileStringW(L"USB",L"ResourcePrefix",L"USB0::0x0483::0x7540::",prefix,256,path);
    if (!n || n>=255 || !WideCharToMultiByte(CP_UTF8,0,prefix,-1,resource_prefix,256,NULL,NULL)
        || _strnicmp(resource_prefix,"USB",3)!=0) enabled=0;
    if(read_ms>5000) read_ms=150;
    if(write_ms>5000) write_ms=0;
}
/* Parse numeric USB fields as decimal or explicit hexadecimal.
   Preserve the configured board and any serial/interface suffix filter. */
static BOOL usb_number(const char **cursor, U32 *value) {
    const char *p=*cursor;
    char *end;
    unsigned long v;
    int base=10;
    if (*p<'0' || *p>'9') return FALSE;
    if (p[0]=='0' && (p[1]=='x' || p[1]=='X')) base=16;
    errno=0;
    v=strtoul(p,&end,base);
    if (errno==ERANGE || end==p || v>0xffffUL ||
        end[0]!=':' || end[1]!=':') return FALSE;
    *value=(U32)v;
    *cursor=end+2;
    return TRUE;
}
static BOOL match_prefix(const char *name,const char *prefix) {
    const char *a,*b;
    U32 av,ap,bv,bp;
    if (!enabled || !prefix[0] || !name || _strnicmp(name,"USB",3)) return FALSE;
    if (!_strnicmp(name,prefix,strlen(prefix))) return TRUE;
    a=strstr(name,"::");
    b=strstr(prefix,"::");
    if (!a || !b || a-name!=b-prefix ||
        _strnicmp(name,prefix,(size_t)(a-name))) return FALSE;
    a+=2; b+=2;
    if (!usb_number(&a,&av) || !usb_number(&a,&ap) ||
        !usb_number(&b,&bv) || !usb_number(&b,&bp)) return FALSE;
    return av==bv && ap==bp && !_strnicmp(a,b,strlen(b));
}
static BOOL target(const char *name) { return match_prefix(name,resource_prefix) || match_prefix(name,resource_prefix2); }
/* Unconditional startup diagnostics, independent of session logging. */
static void startup_log(const wchar_t *message, const wchar_t *detail, DWORD code) {
    HMODULE self=NULL;
    wchar_t path[MAX_PATH], *slash;
    FILE *f=NULL;
    DWORD n;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
          GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
          (LPCWSTR)(const void *)&lock,&self)) return;
    n=GetModuleFileNameW(self,path,MAX_PATH);
    if (!n || n>=MAX_PATH) return;
    slash=wcsrchr(path,L'\\');
    if (!slash) return;
    slash[1]=0;
    if (wcslen(path)+24>=MAX_PATH) return;
    wcscat_s(path,MAX_PATH,L"visa_startup.log");
    if (_wfopen_s(&f,path,L"a") || !f) return;
    fwprintf(f,L"%llu pid=%lu tid=%lu %u-bit %ls %ls code=0x%08lX (%lu)\n",
        (unsigned long long)GetTickCount64(),GetCurrentProcessId(),
        GetCurrentThreadId(),(unsigned)(sizeof(void*)*8),
        message,detail ? detail : L"",code,code);
    fclose(f);
}
#ifndef _WIN64
/* Keep the registered directories available for vendor delayed loads.
   Do not register 64-bit dependency folders in the x86 process. */
static void add_x86_directory(const wchar_t *path) {
    DWORD attrs=GetFileAttributesW(path);
    DLL_DIRECTORY_COOKIE cookie;
    if (attrs==INVALID_FILE_ATTRIBUTES || !(attrs&FILE_ATTRIBUTE_DIRECTORY)) {
        startup_log(L"dependency directory unavailable",path,attrs==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_DIRECTORY);
        return;
    }
    cookie=AddDllDirectory(path);
    if (!cookie) {
        DWORD err=GetLastError();
        startup_log(L"AddDllDirectory failed",path,err);
    } else startup_log(L"dependency directory registered",path,0);
}
#endif
static BOOL CALLBACK init(PINIT_ONCE o, PVOID p, PVOID *c) {
    wchar_t path[MAX_PATH]; UINT n;
    (void)o; (void)p; (void)c;
    startup_log(L"init begin",NULL,0);
#ifdef _WIN64
    n=GetSystemDirectoryW(path,MAX_PATH);
    if (!n || n>=MAX_PATH-16) { startup_log(L"system directory failed",NULL,GetLastError()); return FALSE; }
    wcscat_s(path,MAX_PATH,L"\\visa64.dll");
#else
    {
        wchar_t root[MAX_PATH], dir[MAX_PATH];
        DWORD len=GetEnvironmentVariableW(L"ProgramFiles(x86)",root,MAX_PATH);
        if (!len || len>=MAX_PATH) {
            startup_log(L"ProgramFiles(x86) unavailable",NULL,GetLastError());
            return FALSE;
        }
        if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) {
            DWORD err=GetLastError();
            startup_log(L"SetDefaultDllDirectories failed",NULL,err);
            return FALSE;
        }
        if (swprintf_s(dir,MAX_PATH,L"%ls\\Keysight\\IO Libraries Suite\\bin",root)>0)
            add_x86_directory(dir);
        if (swprintf_s(dir,MAX_PATH,L"%ls\\Keysight\\IO Libraries Suite",root)>0)
            add_x86_directory(dir);
        if (swprintf_s(dir,MAX_PATH,L"%ls\\IVI Foundation\\VISA\\WinNT\\ktvisa\\ktbin",root)>0)
            add_x86_directory(dir);
        if (swprintf_s(dir,MAX_PATH,L"%ls\\IVI Foundation\\VISA\\WinNT\\agvisa\\agbin",root)>0)
            add_x86_directory(dir);
    }
    n=GetSystemWow64DirectoryW(path,MAX_PATH);
    if (!n || n>=MAX_PATH-16) { startup_log(L"system directory failed",NULL,GetLastError()); return FALSE; }
    wcscat_s(path,MAX_PATH,L"\\ktvisa32.dll");
#endif
    startup_log(L"loading backend",path,0);
    real=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!real) { DWORD err=GetLastError(); startup_log(L"LoadLibraryExW failed",path,err); return FALSE; }
    {
        wchar_t loaded[MAX_PATH];
        if (GetModuleFileNameW(real,loaded,MAX_PATH))
            startup_log(L"actual backend module",loaded,0);
    }
    config();
    startup_log(L"backend initialized",NULL,0);
    return TRUE;
}
static FARPROC resolve(const char *name) {
    FARPROC proc; DWORD err; wchar_t wide[128];
    if (!InitOnceExecuteOnce(&once,init,NULL,NULL)) return NULL;
    proc=GetProcAddress(real,name);
    err=proc ? 0 : GetLastError();
    if (!MultiByteToWideChar(CP_ACP,0,name,-1,wide,128)) wide[0]=0;
    startup_log(proc ? L"resolved" : L"GetProcAddress failed",wide,err);
    return proc;
}
#define WRAP(name, args, call) \
VS WINAPI name args { typedef VS (WINAPI *Fn) args; \
    Fn f=(Fn)resolve(#name); if (!f) return ERR; return f call; }
VS WINAPI viOpenDefaultRM(U32 *rm) {
    typedef VS (WINAPI *Fn)(U32 *);
    Fn f; VS st;
    startup_log(L"viOpenDefaultRM entered",NULL,0);
    f=(Fn)resolve("viOpenDefaultRM");
    if (!f) return ERR;
    st=f(rm);
    startup_log(L"viOpenDefaultRM returned",NULL,(DWORD)st);
    return st;
}
VS WINAPI viFindRsrc(U32 rm,const char *expr,U32 *list,U32 *count,char *desc) {
    typedef VS (WINAPI *Fn)(U32,const char *,U32 *,U32 *,char *);
    Fn f=(Fn)resolve("viFindRsrc"); VS st; wchar_t detail[256];
    if (!f) return ERR;
    if (!expr || !MultiByteToWideChar(CP_ACP,0,expr,-1,detail,256)) detail[0]=0;
    startup_log(L"viFindRsrc entered",detail,0);
    st=f(rm,expr,list,count,desc);
    startup_log(L"viFindRsrc returned",NULL,(DWORD)st);
    if (st>=0 && count) startup_log(L"viFindRsrc resource count",NULL,*count);
    return st;
}
VS WINAPI viFindNext(U32 list,char *desc) {
    typedef VS (WINAPI *Fn)(U32,char *);
    Fn f=(Fn)resolve("viFindNext"); VS st;
    if (!f) return ERR;
    st=f(list,desc);
#ifndef _WIN64
    if (clear_find_end && desc && st==(VS)0xBFFF0011u) {
        desc[0]='\0';
        log_event("findnext-end-cleared",list,0,st,0);
    }
#endif
    return st;
}
WRAP(viGetAttribute,(U32 session,U32 attr,void *value),(session,attr,value))
WRAP(viSetAttribute,(U32 session,U32 attr,AS value),(session,attr,value))
WRAP(viParseRsrc,(U32 rm,const char *name,U16 *type,U16 *number),(rm,name,type,number))

VS WINAPI viOpen(U32 rm,const char *name,U32 mode,U32 timeout,U32 *session) {
    typedef VS (WINAPI *Fn)(U32,const char *,U32,U32,U32 *);
    typedef VS (WINAPI *CloseFn)(U32);
    Fn f=(Fn)resolve("viOpen");
    VS st; unsigned i; LONGLONG start;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    start=capture_now();
    st=f(rm,name,mode,timeout,session);
    if(st>=0 && session && target(name)) {
        for(i=0;i<128;i++) if(!entries[i].used) break;
        if(i==128) {
            CloseFn close=(CloseFn)GetProcAddress(real,"viClose");
            if(close) close(*session);
            *session=0; st=(VS)0xBFFF003Cu;
        } else {
            ZeroMemory(&entries[i],sizeof(entries[i]));
            entries[i].used=TRUE; entries[i].session=*session; entries[i].rm=rm;
            entries[i].delay=match_prefix(name,resource_prefix)?read_ms:read_ms2;
            log_event("open",*session,entries[i].delay,st,0);
        }
    }
    capture_event("open",st>=0 && session?*session:0,rm,st,NULL,NULL,0,name,start);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viClose(U32 session) {
    typedef VS (WINAPI *Fn)(U32);
    Fn f=(Fn)resolve("viClose"); VS st; unsigned i; LONGLONG start;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    start=capture_now();
    st=f(session);
    capture_event("close",session,0,st,NULL,NULL,0,NULL,start);
    if(st>=0) for(i=0;i<128;i++) if(entries[i].used &&
        (entries[i].session==session || entries[i].rm==session)) {
        log_event("close",entries[i].session,0,st,0);
        entries[i].used=FALSE;
    }
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viRead(U32 session,unsigned char *buf,U32 count,U32 *actual) {
    typedef VS (WINAPI *Fn)(U32,unsigned char *,U32,U32 *);
    Fn f=(Fn)resolve("viRead"); Entry *e; VS st; double wait; LONGLONG start;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e && !capture_enabled) { ReleaseSRWLockExclusive(&lock); return f(session,buf,count,actual); }
    wait=pace(e,e?e->delay:0);
    start=capture_now();
    st=f(session,buf,count,actual);
    log_event("read",session,st>=0 && actual ? *actual : 0,st,wait);
    capture_event("read",session,count,st,actual,buf,st>=0 && actual && *actual<=count ? *actual : 0,NULL,start);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viWrite(U32 session,const unsigned char *buf,U32 count,U32 *actual) {
    typedef VS (WINAPI *Fn)(U32,const unsigned char *,U32,U32 *);
    Fn f=(Fn)resolve("viWrite"); Entry *e; VS st; double wait; LONGLONG start; LARGE_INTEGER now;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e && !capture_enabled) { ReleaseSRWLockExclusive(&lock); return f(session,buf,count,actual); }
    wait=pace(e,write_ms);
    start=capture_now();
    st=f(session,buf,count,actual);
    if(e && st>=0 && QueryPerformanceCounter(&now)) { e->last=now.QuadPart; e->wrote=TRUE; }
    log_event("write",session,st>=0 && actual ? *actual : 0,st,wait);
    capture_event("write",session,count,st,actual,buf,count,NULL,start);
    ReleaseSRWLockExclusive(&lock);
    return st;
}

WRAP(viClear,(U32 session),(session))

// VISA variadic entry points use cdecl on x86; the fixed va_list
// entry points use the regular VISA stdcall convention.
VS WINAPI viVPrintf(U32 session,const char *format,va_list args) {
    typedef VS (WINAPI *Fn)(U32,const char *,va_list);
    Fn f=(Fn)resolve("viVPrintf");
    Entry *e; VS st; double wait; LONGLONG start; LARGE_INTEGER now;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e && !capture_enabled) { ReleaseSRWLockExclusive(&lock); return f(session,format,args); }
    wait=pace(e,write_ms);
    start=capture_now();
    st=f(session,format,args);
    if(e && st>=0 && QueryPerformanceCounter(&now)) { e->last=now.QuadPart; e->wrote=TRUE; }
    log_event("vprintf",session,0,st,wait);
    capture_event("vprintf",session,0,st,NULL,NULL,0,format,start);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viVScanf(U32 session,const char *format,va_list args) {
    typedef VS (WINAPI *Fn)(U32,const char *,va_list);
    Fn f=(Fn)resolve("viVScanf");
    Entry *e; VS st; double wait; LONGLONG start;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e && !capture_enabled) { ReleaseSRWLockExclusive(&lock); return f(session,format,args); }
    wait=pace(e,e?e->delay:0);
    start=capture_now();
    st=f(session,format,args);
    log_event("vscanf",session,0,st,wait);
    capture_event("vscanf",session,0,st,NULL,NULL,0,format,start);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS __cdecl viPrintf(U32 session,const char *format,...) {
    VS st; va_list args;
    va_start(args,format);
    st=viVPrintf(session,format,args);
    va_end(args);
    return st;
}
VS __cdecl viScanf(U32 session,const char *format,...) {
    VS st; va_list args;
    va_start(args,format);
    st=viVScanf(session,format,args);
    va_end(args);
    return st;
}
