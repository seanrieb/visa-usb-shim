// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <wchar.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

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
static wchar_t log_path[MAX_PATH];
static char resource_prefix[256] = "USB0::0x0483::0x7540::";
typedef struct { U32 session, rm; BOOL used, wrote; LONGLONG last; } Entry;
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
    wcscat_s(path,MAX_PATH,L"visa_proxy.ini");
    enabled=GetPrivateProfileIntW(L"USB",L"Enabled",1,path);
    read_ms=GetPrivateProfileIntW(L"USB",L"MinimumWriteReadDelayMs",150,path);
    write_ms=GetPrivateProfileIntW(L"USB",L"MinimumWriteWriteDelayMs",0,path);
    logging=GetPrivateProfileIntW(L"General",L"Logging",1,path);
    n=GetPrivateProfileStringW(L"USB",L"ResourcePrefix",L"USB0::0x0483::0x7540::",prefix,256,path);
    if (!n || n>=255 || !WideCharToMultiByte(CP_UTF8,0,prefix,-1,resource_prefix,256,NULL,NULL)
        || _strnicmp(resource_prefix,"USB",3)!=0) enabled=0;
    if(read_ms>5000) read_ms=150;
    if(write_ms>5000) write_ms=0;
}
static BOOL target(const char *name) {
    return enabled && name && !_strnicmp(name,"USB",3) &&
      !_strnicmp(name,resource_prefix,strlen(resource_prefix));
}
static BOOL CALLBACK init(PINIT_ONCE o, PVOID p, PVOID *c) {
    wchar_t path[MAX_PATH]; UINT n;
    (void)o; (void)p; (void)c;
    #ifdef _WIN64
    n=GetSystemDirectoryW(path, MAX_PATH);
#else
    n=GetSystemWow64DirectoryW(path, MAX_PATH);
#endif
    if (!n || n >= MAX_PATH-12) return FALSE;
    #ifdef _WIN64
    wcscat_s(path, MAX_PATH, L"\\visa64.dll");
#else
    wcscat_s(path, MAX_PATH, L"\\visa32.dll");
#endif
    real=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!real) return FALSE;
    config();
    OutputDebugStringW(L"VISA proxy: loaded system VISA router\n");
    return TRUE;
}
static FARPROC resolve(const char *name) {
    if (!InitOnceExecuteOnce(&once,init,NULL,NULL)) return NULL;
    return GetProcAddress(real,name);
}
#define WRAP(name, args, call) \
VS WINAPI name args { typedef VS (WINAPI *Fn) args; \
    Fn f=(Fn)resolve(#name); if (!f) return ERR; return f call; }
WRAP(viOpenDefaultRM,(U32 *rm),(rm))
WRAP(viFindRsrc,(U32 rm,const char *expr,U32 *list,U32 *count,char *desc),(rm,expr,list,count,desc))
WRAP(viFindNext,(U32 list,char *desc),(list,desc))
WRAP(viGetAttribute,(U32 session,U32 attr,void *value),(session,attr,value))
WRAP(viSetAttribute,(U32 session,U32 attr,AS value),(session,attr,value))
WRAP(viParseRsrc,(U32 rm,const char *name,U16 *type,U16 *number),(rm,name,type,number))

VS WINAPI viOpen(U32 rm,const char *name,U32 mode,U32 timeout,U32 *session) {
    typedef VS (WINAPI *Fn)(U32,const char *,U32,U32,U32 *);
    typedef VS (WINAPI *CloseFn)(U32);
    Fn f=(Fn)resolve("viOpen");
    VS st; unsigned i;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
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
            log_event("open",*session,read_ms,st,0);
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viClose(U32 session) {
    typedef VS (WINAPI *Fn)(U32);
    Fn f=(Fn)resolve("viClose"); VS st; unsigned i;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    st=f(session);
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
    Fn f=(Fn)resolve("viRead"); Entry *e; VS st; double wait;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e) { ReleaseSRWLockExclusive(&lock); return f(session,buf,count,actual); }
    wait=pace(e,read_ms);
    st=f(session,buf,count,actual);
    log_event("read",session,st>=0 && actual ? *actual : 0,st,wait);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viWrite(U32 session,const unsigned char *buf,U32 count,U32 *actual) {
    typedef VS (WINAPI *Fn)(U32,const unsigned char *,U32,U32 *);
    Fn f=(Fn)resolve("viWrite"); Entry *e; VS st; double wait; LARGE_INTEGER now;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e) { ReleaseSRWLockExclusive(&lock); return f(session,buf,count,actual); }
    wait=pace(e,write_ms);
    st=f(session,buf,count,actual);
    if(st>=0 && QueryPerformanceCounter(&now)) { e->last=now.QuadPart; e->wrote=TRUE; }
    log_event("write",session,st>=0 && actual ? *actual : 0,st,wait);
    ReleaseSRWLockExclusive(&lock);
    return st;
}

WRAP(viClear,(U32 session),(session))

// VISA variadic entry points use cdecl on x86; the fixed va_list
// entry points use the regular VISA stdcall convention.
VS WINAPI viVPrintf(U32 session,const char *format,va_list args) {
    typedef VS (WINAPI *Fn)(U32,const char *,va_list);
    Fn f=(Fn)resolve("viVPrintf");
    Entry *e; VS st; double wait; LARGE_INTEGER now;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e) { ReleaseSRWLockExclusive(&lock); return f(session,format,args); }
    wait=pace(e,write_ms);
    st=f(session,format,args);
    if(st>=0 && QueryPerformanceCounter(&now)) { e->last=now.QuadPart; e->wrote=TRUE; }
    log_event("vprintf",session,0,st,wait);
    ReleaseSRWLockExclusive(&lock);
    return st;
}
VS WINAPI viVScanf(U32 session,const char *format,va_list args) {
    typedef VS (WINAPI *Fn)(U32,const char *,va_list);
    Fn f=(Fn)resolve("viVScanf");
    Entry *e; VS st; double wait;
    if(!f) return ERR;
    AcquireSRWLockExclusive(&lock);
    e=lookup(session);
    if(!e) { ReleaseSRWLockExclusive(&lock); return f(session,format,args); }
    wait=pace(e,read_ms);
    st=f(session,format,args);
    log_event("vscanf",session,0,st,wait);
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
