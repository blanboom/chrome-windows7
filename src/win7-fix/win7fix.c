// KxWin7Fix.dll - Windows 7 compatibility shim for Chrome.
// Injected via AppInit_DLLs. Responsibilities:
//  1. Prefill chrome.dll delay-load IAT entries for Win8+/Win10+ functions
//     missing on Win7, preventing the fatal delay-load failure (0x80000003).
//  2. Hook chrome.dll's DefWindowProcW IAT entry to zero the non-client area
//     of Chrome_WidgetWin frame windows (removes Aero glass borders) while
//     preserving manual edge-resize hit testing.

typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef long long LONGLONG;
typedef unsigned long long ULONGLONG;
typedef unsigned long long UINT64;
typedef long long INT64;
typedef ULONGLONG ULONG_PTR;
typedef ULONGLONG SIZE_T;
typedef ULONG_PTR WPARAM;
typedef ULONG_PTR LPARAM;
typedef long long LRESULT;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef void* HMODULE;
typedef void* HWND;
typedef void* HINSTANCE;
typedef void* HINTERNET;
typedef unsigned short WCHAR;
typedef const unsigned short* PCWSTR;
typedef unsigned short* PWSTR;
typedef void* PSID;
typedef long HRESULT;
typedef unsigned long ULONG;
typedef void* LPVOID;
typedef long LONG;

#define TRUE 1
#define FALSE 0
#define NULL ((void*)0)
#define IMAGE_DOS_SIGNATURE 0x5A4D
#define IMAGE_NT_SIGNATURE 0x00004550
#define IMAGE_DIRECTORY_ENTRY_IMPORT 1
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT 13
#define PAGE_EXECUTE_READWRITE 0x40
#define MEM_COMMIT 0x1000
#define WM_NCCALCSIZE 0x0083
#define WM_NCHITTEST 0x0084
#define HTCLIENT 1
#define HTLEFT 10
#define HTRIGHT 11
#define HTTOP 12
#define HTTOPLEFT 13
#define HTTOPRIGHT 14
#define HTBOTTOM 15
#define HTBOTTOMLEFT 16
#define HTBOTTOMRIGHT 17

typedef struct { LONG left,top,right,bottom; } RECT;

__declspec(dllimport) char* __stdcall GetCommandLineA(void);
__declspec(dllimport) HMODULE __stdcall GetModuleHandleW(PCWSTR);
__declspec(dllimport) void* __stdcall GetProcAddress(HMODULE,const char*);
__declspec(dllimport) HANDLE __stdcall CreateThread(void*,SIZE_T,void*(__stdcall*)(void*),void*,DWORD,DWORD*);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);
__declspec(dllimport) void __stdcall Sleep(DWORD);
__declspec(dllimport) BOOL __stdcall VirtualProtect(void*,SIZE_T,DWORD,DWORD*);
typedef struct { ULONG_PTR BaseAddress; ULONG_PTR AllocationBase; DWORD AllocationProtect;
#ifdef _WIN64
    DWORD __align;
#endif
    SIZE_T RegionSize; DWORD State; DWORD Protect; DWORD Type;
#ifdef _WIN64
    DWORD __align2;
#endif
} CW7_MBI;
__declspec(dllimport) SIZE_T __stdcall VirtualQuery(void*,CW7_MBI*,SIZE_T);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameW(HMODULE,PWSTR,DWORD);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void* __stdcall HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) BOOL __stdcall OpenProcessToken(HANDLE, DWORD, HANDLE*);
__declspec(dllimport) BOOL __stdcall GetTokenInformation(HANDLE, int, void*, DWORD, DWORD*);
static char* cstrstr(const char* h, const char* n){
    if(!h||!n)return 0;
    for(;*h;h++){const char*a=h,*b=n;while(*b&&*a==*b){a++;b++;}if(!*b)return (char*)h;}
    return 0;
}
#define TOKEN_QUERY 8
#define TokenIntegrityLevel 25
#define TokenIsAppContainer 29
/* ---------- self-sufficient module/export resolution ----------
   VxKex rewrites IAT entries inside target processes, and its kxbase
   GetModuleHandleW crashes when its per-process state is missing.
   We therefore resolve modules by walking the PEB loader list and
   resolve exports by parsing the export table ourselves. */

typedef struct { void* a; void* b; void* c; } LDR3;
static void* peb_module_base(const unsigned short* want){
    ULONG_PTR peb;
    __asm__ volatile("movq %%gs:0x60,%0":"=r"(peb));
    if(!peb)return 0;
    /* PEB+0x18 = Ldr ; Ldr+0x10 = InLoadOrderModuleList head (x64) */
    ULONG_PTR ldr=*(ULONG_PTR*)(peb+0x18);
    if(!ldr)return 0;
    ULONG_PTR head=ldr+0x10;
    ULONG_PTR cur=*(ULONG_PTR*)head;
    int guard=0;
    while(cur&&cur!=head&&guard++<200){
        /* LDR_DATA_TABLE_ENTRY x64:
           +0x00 InLoadOrderLinks (16)
           +0x10 InMemoryOrderLinks (16)
           +0x20 InInitializationOrderLinks (16)
           +0x30 DllBase
           +0x58 BaseDllName UNICODE_STRING (len@0x58,maxlen@0x5a,buf@0x60) */
        void* base=*(void**)(cur+0x30);
        unsigned short blen=*(unsigned short*)(cur+0x58);
        unsigned short* bname=*(unsigned short**)(cur+0x60);
        if(bname&&blen){
            unsigned int n=blen/2,i=0;
            /* case-insensitive compare, want is lowercase input? compare case-insensitively */
            int match=1;
            for(i=0;i<n;i++){
                unsigned short c=bname[i];
                if(c>='A'&&c<='Z')c=(unsigned short)(c+32);
                unsigned short w=want[i];
                if(w>='A'&&w<='Z')w=(unsigned short)(w+32);
                if(c!=w){match=0;break;}
            }
            if(match&&i==n&&want[i]==0)return base;
        }
        cur=*(ULONG_PTR*)cur;
    }
    return 0;
}

static void* export_lookup(void* base,const char* name){
    if(!base)return 0;
    ULONG_PTR b=(ULONG_PTR)base;
    DWORD nth=*(DWORD*)(b+0x3c);
    ULONG_PTR opt=b+nth+0x18;
    DWORD exp_rva=*(DWORD*)(opt+0x70); /* IMAGE_DIRECTORY_ENTRY_EXPORT=0 */
    if(!exp_rva)return 0;
    ULONG_PTR exp=b+exp_rva;
    DWORD n_names=*(DWORD*)(exp+0x18);
    DWORD names_rva=*(DWORD*)(exp+0x20);
    DWORD ords_rva=*(DWORD*)(exp+0x24);
    DWORD funcs_rva=*(DWORD*)(exp+0x1c);
    DWORD* names=(DWORD*)(b+names_rva);
    unsigned short* ords=(unsigned short*)(b+ords_rva);
    DWORD* funcs=(DWORD*)(b+funcs_rva);
    for(DWORD i=0;i<n_names;i++){
        const char* n=(const char*)(b+names[i]);
        const char* w=name;
        int eq=1;
        while(*w){if(*w!=*n){eq=0;break;}w++;n++;}
        if(eq&&*n==0){
            DWORD frva=funcs[ords[i]];
            /* ignore forwarded exports */
            if(frva>=exp_rva&&frva<exp_rva+*(DWORD*)(exp+0x04+0x0c))return 0;
            return (void*)(b+frva);
        }
    }
    return 0;
}

typedef BOOL (__stdcall *GetClassNameW_t)(HWND,PWSTR,int);
typedef BOOL (__stdcall *GetWindowRect_t)(HWND,RECT*);
static GetClassNameW_t pGetClassNameW;
static GetWindowRect_t pGetWindowRect;
static int u32_ready=0;
static void ensure_u32(void){
    if(!u32_ready){
        HMODULE u=GetModuleHandleW(L"user32.dll");
        if(u){
            pGetClassNameW=(GetClassNameW_t)GetProcAddress(u,"GetClassNameW");
            pGetWindowRect=(GetWindowRect_t)GetProcAddress(u,"GetWindowRect");
        }
        u32_ready=1;
    }
}
__declspec(dllimport) DWORD __stdcall SetLastError(DWORD);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE,const void*,DWORD,DWORD*,void*);
__declspec(dllimport) HANDLE __stdcall CreateFileW(PCWSTR,DWORD,DWORD,void*,DWORD,DWORD,HANDLE);
__declspec(dllimport) DWORD __stdcall SetFilePointer(HANDLE,LONG,LONG*,DWORD);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) void* __stdcall AddVectoredExceptionHandler(ULONG,void*);
typedef struct { DWORD code; DWORD flags; void* rec; void* addr; DWORD nparams; ULONG_PTR info[15]; } EXCREC;
typedef struct { EXCREC* rec; void* ctx; } EXCPTRS;

typedef LRESULT (__stdcall *DefWindowProcW_t)(HWND,UINT,WPARAM,LPARAM);

unsigned long _tls_index=0;

/* ---------- small utils ---------- */
static int strieq_ascii(const char*a,const char*b){
    while(*a&&*b){
        char x=*a,y=*b;
        if(x>='A'&&x<='Z')x=(char)(x+32);
        if(y>='A'&&y<='Z')y=(char)(y+32);
        if(x!=y)return 0;
        a++;b++;
    }
    return *a==*b;
}
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetProcessId(HANDLE);
__declspec(dllimport) DWORD __stdcall GetFileType(HANDLE);
__declspec(dllimport) BOOL __stdcall PeekNamedPipe(HANDLE,void*,DWORD,DWORD*,DWORD*,DWORD*);
__declspec(dllimport) BOOL __stdcall GetNamedPipeInfo(HANDLE,DWORD*,DWORD*,DWORD*,DWORD*);
static void logline(const char*tag,const char*name){
    unsigned short p[64];int i=0;const char*t="C:/w7logs/wf";
    while(*t){p[i++]=(unsigned short)(*t);t++;}
    {DWORD pid=GetCurrentProcessId();char pd[16];int pn=0;DWORD x2=pid;
     char tmp2[16];int t2=0;if(!x2)tmp2[t2++]='0';
     while(x2){tmp2[t2++]=(char)('0'+(x2%10));x2/=10;}
     while(t2)pd[pn++]=tmp2[--t2];pd[pn]=0;
     for(int q=0;q<pn;q++)p[i++]=(unsigned short)pd[q];}
    {const char*t2=".log";while(*t2){p[i++]=(unsigned short)(*t2);t2++;}p[i]=0;}
    HANDLE f=CreateFileW(p,0x40000000,7,0,4,0x80,0); /* OPEN_ALWAYS, share r/w/del */
    if(!f||(ULONG_PTR)f==(ULONG_PTR)-1)return;
    SetFilePointer(f,0,0,2);
    char buf[256];int n=0;
    while(*tag&&n<200)buf[n++]=*tag++;
    buf[n++]=' ';
    while(*name&&n<230)buf[n++]=*name++;
    buf[n++]='\r';buf[n++]='\n';
    DWORD w;WriteFile(f,buf,n,&w,0);
    CloseHandle(f);
}

/* ---------- implementations of missing Win8+/Win10+ functions ---------- */

typedef BOOL (__stdcall *RtlGenRandom_t)(void*,ULONG);
static RtlGenRandom_t pRtlGenRandom;
static volatile int rng_ready=0;

static BOOL __stdcall impl_ProcessPrng(void* buf,SIZE_T len){
    if(!rng_ready){
        HMODULE a=GetModuleHandleW(L"advapi32.dll");
        if(a)pRtlGenRandom=(RtlGenRandom_t)GetProcAddress(a,"SystemFunction036");
        rng_ready=pRtlGenRandom?1:-1;
    }
    if(!pRtlGenRandom)return FALSE;
    BYTE* p=(BYTE*)buf;
    while(len){
        ULONG chunk=(len>0x10000)?0x10000:(ULONG)len;
        if(!pRtlGenRandom(p,chunk))return FALSE;
        p+=chunk;len-=chunk;
    }
    return TRUE;
}

/* user32 pointer-input APIs: no such input on Win7 -> report absence */
static BOOL __stdcall impl_GetPointerType(UINT id,UINT* t){(void)id;(void)t;SetLastError(87);return FALSE;}
static BOOL __stdcall impl_GetPointerDevices(UINT* c,void* d){(void)d;if(c)*c=0;SetLastError(87);return FALSE;}
static BOOL __stdcall impl_GetPointerDevice(HANDLE h,void* i){(void)h;(void)i;SetLastError(87);return FALSE;}
static BOOL __stdcall impl_GetPointerPenInfo(UINT id,void* i){(void)id;(void)i;SetLastError(87);return FALSE;}
static HANDLE __stdcall impl_RegisterPointerDeviceNotifications(HWND w,BOOL r){(void)w;(void)r;SetLastError(87);return NULL;}
static BOOL __stdcall impl_IsWindowArranged(HWND w){(void)w;return FALSE;}

/* power notifications: benign dummy registration */
static HANDLE __stdcall impl_RegisterSuspendResumeNotification(HANDLE h,DWORD f){(void)h;(void)f;return (HANDLE)(ULONG_PTR)0x5352;}
static BOOL __stdcall impl_UnregisterSuspendResumeNotification(HANDLE h){(void)h;return TRUE;}

/* ole32 WinRT agile reference: not supported */
static HRESULT __stdcall impl_RoGetAgileReference(UINT opt,void* riid,void* unk,void** out){
    (void)opt;(void)riid;(void)unk;if(out)*out=NULL;return (HRESULT)0x80004001;
}

/* netapi32 AAD join: Win7 is never AAD-joined -> success with NULL info */
static DWORD __stdcall impl_NetGetAadJoinInformation(PCWSTR u,void** info){
    (void)u;if(info)*info=NULL;return 0;
}
static void __stdcall impl_NetFreeAadJoinInformation(void* info){(void)info;}

/* userenv appcontainer sid: impossible on Win7 */
static BOOL __stdcall impl_DeriveAppContainerSidFromAppContainerName(PCWSTR n,PSID* s){
    (void)n;(void)s;SetLastError(50);return FALSE;
}

/* advapi32 ETW: accept silently */
static DWORD __stdcall impl_EventSetInformation(HANDLE h,UINT cls,void* info,ULONG len){
    (void)h;(void)cls;(void)info;(void)len;return 0;
}

/* winhttp proxy resolver: fail gracefully, chrome falls back */
static DWORD __stdcall impl_WinHttpCreateProxyResolver(HINTERNET s,HINTERNET* r){
    (void)s;if(r)*r=NULL;return 12029;
}
static DWORD __stdcall impl_WinHttpGetProxyForUrlEx(HINTERNET r,PCWSTR u,void* o,void* c){
    (void)r;(void)u;(void)o;(void)c;return 12029;
}
static DWORD __stdcall impl_WinHttpGetProxyResult(HINTERNET r,void* out){
    (void)r;(void)out;return 12029;
}
static void __stdcall impl_WinHttpFreeProxyResult(void* r){(void)r;}

typedef LRESULT (__stdcall *DefW_t)(HWND,UINT,WPARAM,LPARAM);
static LRESULT __stdcall hook_DefWindowProcW_fwd(HWND w,UINT msg,WPARAM wp,LPARAM lp);
/* additional missing functions */
static HRESULT __stdcall impl_MFCreateDXGIDeviceManager(void* token,void** mgr){(void)token;if(mgr)*mgr=NULL;return (HRESULT)0x80004001;}
static HRESULT __stdcall impl_MFCreateDXGISurfaceBuffer(void* iid,void* surf,UINT sub,BOOL bottom,void** out){(void)iid;(void)surf;(void)sub;(void)bottom;if(out)*out=NULL;return (HRESULT)0x80004001;}
static HRESULT __stdcall impl_MFLockDXGIDeviceManager(void* mgr){(void)mgr;return (HRESULT)0x80004001;}
static HRESULT __stdcall impl_MFUnlockDXGIDeviceManager(void* mgr){(void)mgr;return (HRESULT)0x80004001;}
static HRESULT __stdcall impl_UiaDisconnectAllProviders(void){return 0;}
static HRESULT __stdcall impl_UiaDisconnectProvider(void* p){(void)p;return 0;}
static DWORD __stdcall impl_Tbsi_GetDeviceInfo(unsigned int size,void* info){(void)size;(void)info;return 0x8028400F; /* TBS_E_TPM_NOT_FOUND */}
static long __stdcall impl_NCryptCreateClaim(void* key,void* blob,DWORD flags,void** out){(void)key;(void)blob;(void)flags;if(out)*out=NULL;return (long)0x80090029; /* NTE_NOT_SUPPORTED-ish */}

/* precise interrupt time: fall back to the imprecise win7 variants */
typedef BOOL (__stdcall *QIT_t)(ULONGLONG*);
static BOOL __stdcall impl_QueryInterruptTimePrecise(ULONGLONG* out){
    HMODULE k=GetModuleHandleW(L"kernel32.dll");
    QIT_t f=k?(QIT_t)GetProcAddress(k,"QueryInterruptTime"):0;
    if(f)return f(out);
    return FALSE;
}
static BOOL __stdcall impl_QueryUnbiasedInterruptTimePrecise(ULONGLONG* out){
    HMODULE k=GetModuleHandleW(L"kernel32.dll");
    QIT_t f=k?(QIT_t)GetProcAddress(k,"QueryUnbiasedInterruptTime"):0;
    if(f)return f(out);
    return FALSE;
}
/* CompareObjectHandles: win7 lacks it; handle equality is a safe approximation for chrome's use */
static BOOL __stdcall impl_CompareObjectHandles(HANDLE a,HANDLE b){return a==b?TRUE:FALSE;}

typedef struct { const char* dll; const char* name; void* impl; } FixEntry;
static int env_flag(const char* name);
static FixEntry g_fixes[]={
    /* module names below are the RENAMED imports (binary-patched): the only
       entry still needed is the border-hook, since missing-API implementations
       now live in the w7*.dll proxies. */
    {0,0,0}
};
static FixEntry g_fixes_border[]={
    {"w7u32.dll","DefWindowProcW",(void*)hook_DefWindowProcW_fwd},
    {0,0,0}
};

/* ---------- border hook ---------- */
static DefWindowProcW_t orig_DefWindowProcW;

static LRESULT __stdcall hook_DefWindowProcW_fwd(HWND w,UINT msg,WPARAM wp,LPARAM lp);

static int class_is_chrome_frame(HWND w){
    unsigned short cls[64];cls[0]=0;
    ensure_u32();if(pGetClassNameW)pGetClassNameW(w,(PWSTR)cls,64);
    const char*want="Chrome_WidgetWin";
    int i=0;
    while(want[i]){
        unsigned short c=cls[i];
        if(c!=(unsigned short)want[i])return 0;
        i++;
    }
    return 1;
}

static LRESULT __stdcall hook_DefWindowProcW_impl(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_NCCALCSIZE&&wp){
        if(class_is_chrome_frame(w)){
            return 0;
        }
    }
    if(msg==WM_NCHITTEST){
        if(class_is_chrome_frame(w)){
            RECT rc;if(!pGetWindowRect)return orig_DefWindowProcW(w,msg,wp,lp);pGetWindowRect(w,&rc);
            int x=(int)(short)(lp&0xffff),y=(int)(short)((lp>>16)&0xffff);
            const int edge=6;
            int L=(x-rc.left)<edge, R=(rc.right-x)<=edge;
            int T=(y-rc.top)<edge, B=(rc.bottom-y)<=edge;
            if(L&&T)return HTTOPLEFT;
            if(R&&T)return HTTOPRIGHT;
            if(L&&B)return HTBOTTOMLEFT;
            if(R&&B)return HTBOTTOMRIGHT;
            if(L)return HTLEFT;
            if(R)return HTRIGHT;
            if(T)return HTTOP;
            if(B)return HTBOTTOM;
            return HTCLIENT;
        }
    }
    return orig_DefWindowProcW(w,msg,wp,lp);
}

static LRESULT __stdcall hook_DefWindowProcW_fwd(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    if(!orig_DefWindowProcW){
        ensure_u32();
        HMODULE u=GetModuleHandleW(L"user32.dll");
        if(u)orig_DefWindowProcW=(DefWindowProcW_t)GetProcAddress(u,"DefWindowProcW");
    }
    return hook_DefWindowProcW_impl(w,msg,wp,lp);
}

/* ---------- in-process EAT patching ----------
   Some chrome code probes kernel32 dynamically (GetProcAddress) bypassing the
   w7k32 proxy, so functions that exist on win7 but reject new arguments must be
   fixed inside kernel32's loaded export table itself. */
__declspec(dllimport) BOOL __stdcall InitializeCriticalSectionAndSpinCount(void*,DWORD);
static BOOL __stdcall fix_InitializeCriticalSectionEx(void* cs,DWORD spin,DWORD flags){
    (void)flags;
    return InitializeCriticalSectionAndSpinCount(cs,spin);
}
static int strieq_a(const char* a,const char* b){
    while(*a&&*b){char x=*a++,y=*b++;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return 0;}
    return *a==*b;
}
static DWORD nt_headers_off(ULONG_PTR base);
static int nt_nthcheck(ULONG_PTR base,DWORD nth);
static void patch_eat(const unsigned short* modname,const char* fname,void* newptr){
    ULONG_PTR base=(ULONG_PTR)peb_module_base(modname);
    if(!base)return;
    DWORD nth=nt_headers_off(base);
    if(nt_nthcheck(base,nth))return;
    ULONG_PTR opt=base+nth+0x18;
    DWORD exprva=*(DWORD*)(opt+0x70);
    if(!exprva)return;
    DWORD* ed=(DWORD*)(base+exprva);
    DWORD nname=ed[6];
    DWORD eatrva=ed[7],nptrva=ed[8],notrva=ed[9];
    DWORD* npt=(DWORD*)(base+nptrva);
    unsigned short* no=(unsigned short*)(base+notrva);
    ULONGLONG* eat=(ULONGLONG*)(base+eatrva);
    logline("pe-scan",fname);
    for(DWORD i=0;i<nname;i++){
        const char* nm=(const char*)(base+npt[i]);
        if(strieq_a(nm,fname)){
            DWORD old;
            logline("pe-match",fname);
            if(VirtualProtect(&eat[no[i]],8,PAGE_EXECUTE_READWRITE,&old)){
                logline("pe-prot",fname);
                eat[no[i]]=(ULONGLONG)(ULONG_PTR)newptr;
                logline("pe-wrote",fname);
                VirtualProtect(&eat[no[i]],8,old,&old);
                logline("eatfix",fname);
            }
            return;
        }
    }
}
/* CloseHandle hardening: win7 kernelbase raises STATUS_INVALID_HANDLE (0xC0000008)
   for bad closes where chrome expects win10-tolerant behavior. Validate first and
   swallow invalid closes instead of letting the exception kill the process. */
typedef long (__stdcall *NtQueryObject_t)(HANDLE,ULONG,void*,ULONG,void*);
typedef long (__stdcall *NtClose_t)(HANDLE);
static NtClose_t pNtClose;
static BOOL __stdcall fix_CloseHandle(HANDLE h){
    if(!h||h==(HANDLE)(ULONG_PTR)-1){
        return TRUE; /* swallow: closing null/pseudo is harmless in practice */
    }
    static NtQueryObject_t ntqo;
    if(!ntqo){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)ntqo=(NtQueryObject_t)GetProcAddress(nt,"NtQueryObject");
        if(!ntqo)ntqo=(NtQueryObject_t)(ULONG_PTR)-1;
    }
    if(ntqo!=(NtQueryObject_t)(ULONG_PTR)-1){
        char buf[64];
        long st=ntqo(h,0,buf,sizeof(buf),0); /* ObjectBasicInformation */
        if(st!=0){
            /* invalid or unqueryable handle: swallow rather than crash */
            return TRUE;
        }
    }
    /* valid handle: close via NtClose directly to avoid kernelbase raise paths */
    if(!pNtClose){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)pNtClose=(NtClose_t)GetProcAddress(nt,"NtClose");
    }
    if(pNtClose){
        long st=pNtClose(h);
        return st==0?1:0;
    }
    return CloseHandle(h);
}
/* hex logger for diagnostics */
static void loghex3(const char*tag,ULONGLONG a,ULONGLONG b,ULONGLONG c){
    char tmp[160];int n=0;
    while(*tag&&n<60)tmp[n++]=*tag++;
    tmp[n++]=' ';
    ULONGLONG vals[3]={a,b,c};
    for(int k=0;k<3;k++){
        ULONGLONG v=vals[k];
        tmp[n++]='0';tmp[n++]='x';
        for(int s=60;s>=0;s-=4){int d=(int)((v>>s)&15);tmp[n++]=(char)(d<10?'0'+d:'a'+d-10);}
        tmp[n++]=' ';
    }
    tmp[n]=0;
    logline("hx",tmp);
}

/* handle passing diagnostics + win7 tolerance fixes */
typedef BOOL (__stdcall *SHI_t)(HANDLE,DWORD,DWORD);
typedef BOOL (__stdcall *DH_t)(HANDLE,HANDLE,HANDLE,HANDLE*,DWORD,BOOL,DWORD);
static SHI_t orig_SHI;
static DH_t orig_DH;
/* HANDLE_FLAG_PROTECT_FROM_CLOSE=0x2 unsupported on win7: strip + retry */
static BOOL __stdcall fix_SetHandleInformation(HANDLE h,DWORD mask,DWORD flags){
    if(!orig_SHI){
        HMODULE k=GetModuleHandleW(L"kernelbase.dll");
        if(!k)k=GetModuleHandleW(L"kernel32.dll");
        if(k)orig_SHI=(SHI_t)GetProcAddress(k,"SetHandleInformation");
    }
    BOOL r=orig_SHI?orig_SHI(h,mask,flags):0;
    if(!r){
        DWORD err=GetLastError();
        if((mask&2)||(flags&2)){
            DWORD nmask=mask&~2u,nflags=flags&~2u;
            BOOL r2=orig_SHI?orig_SHI(h,nmask,nflags):0;
            loghex3("shi-strip",(ULONGLONG)(ULONG_PTR)h,mask,r2?1:0);
            if(!nmask)return 1;
            return r2;
        }
        loghex3("shi-fail",(ULONGLONG)(ULONG_PTR)h,mask,err);
        SetLastError(err);
        return r;
    }
    return r;
}
static BOOL __stdcall hook_DuplicateHandle(HANDLE sp,HANDLE sh,HANDLE tp,HANDLE*th,DWORD acc,BOOL inh,DWORD opt){
    if(!orig_DH){
        HMODULE k=GetModuleHandleW(L"kernelbase.dll");
        if(!k)k=GetModuleHandleW(L"kernel32.dll");
        if(k)orig_DH=(DH_t)GetProcAddress(k,"DuplicateHandle");
    }
    BOOL r=orig_DH?orig_DH(sp,sh,tp,th,acc,inh,opt):0;
    if(!r){
        DWORD err=GetLastError();
        loghex3("dup-fail",(ULONGLONG)(ULONG_PTR)sh,opt,err);
        SetLastError(err);
    }
    return r;
}
static void apply_eat_fixes(void){
    /* EAT patching removed: EAT entries are 32-bit RVAs, not absolute pointers;
       writing qwords corrupted kernel32 exports. Static imports are covered by
       w7k32 proxy overrides, dynamic resolution by hook_GetProcAddress. */
    logline("aef","noop");
}

/* ---------- PE parsing / patching ---------- */
typedef struct { DWORD grAttrs,rvaDllName,rvaHmod,rvaIAT,rvaINT,rvaBound,rvaUnload,dwTime; } DelayDesc;

static void* rva2ptr(ULONG_PTR base,DWORD rva){return (void*)(base+rva);}
static int nt_nthcheck(ULONG_PTR base,DWORD nth){
    if(!base)return 1;
    if(*(unsigned short*)base!=0x5A4D)return 1;
    if(nth>0x1000)return 1;
    if(*(DWORD*)(base+nth)!=0x00004550)return 1;
    return 0;
}

static DWORD nt_headers_off(ULONG_PTR base){
    return *(DWORD*)(base+0x3c);
}

__declspec(dllimport) DWORD __stdcall GetModuleFileNameA(HANDLE,char*,DWORD);
__declspec(dllimport) HMODULE __stdcall GetModuleHandleA(const char*);
/* ---------- GetProcAddress failure logging hook ---------- */
typedef void* (__stdcall *GPA_t)(HMODULE,const char*);
static GPA_t g_orig_gpa=0;
typedef struct { unsigned short len,maxlen; WCHAR* buf; } CW7USTR;
typedef struct {
    DWORD len; HANDLE root; CW7USTR* name; DWORD attrs; void* sd; void* sqos;
} CW7_OBJATTR;
typedef long (__stdcall *NTCS_t)(HANDLE*,DWORD,CW7_OBJATTR*,void*,DWORD,DWORD,HANDLE);
static NTCS_t real_NtCreateSection;
static volatile long nsecn;
static long __stdcall fix_NtCreateSection(HANDLE*,DWORD,CW7_OBJATTR*,void*,DWORD,DWORD,HANDLE);
static long __stdcall hook_NtDuplicateObject(HANDLE,HANDLE,HANDLE,HANDLE*,DWORD,DWORD,DWORD);
__declspec(dllimport) void* __stdcall VirtualAllocEx(HANDLE,void*,ULONG_PTR,DWORD,DWORD);
__declspec(dllimport) void* __stdcall VirtualAlloc(void*,ULONG_PTR,DWORD,DWORD);
__declspec(dllimport) void* __stdcall MapViewOfFileEx(HANDLE,DWORD,DWORD,DWORD,ULONG_PTR,void*);
__declspec(dllimport) void* __stdcall MapViewOfFile(HANDLE,DWORD,DWORD,DWORD,ULONG_PTR);
__declspec(dllimport) int __stdcall UnmapViewOfFile(void*);
/* ---------- win10 memory/thread API implementations ---------- */
static void* __stdcall fix_VirtualAlloc2(HANDLE proc,void* base,ULONG_PTR size,DWORD type,DWORD prot,void* xparams,DWORD xcount){
    (void)xparams;(void)xcount;
    if(!proc||(ULONG_PTR)proc==(ULONG_PTR)-1||(ULONG_PTR)proc==(ULONG_PTR)-2||GetProcessId(proc)==GetCurrentProcessId())
        return VirtualAlloc(base,size,type,prot);
    return VirtualAllocEx(proc,base,size,type,prot);
}
static void* __stdcall fix_MapViewOfFile3(HANDLE mapping,HANDLE proc,void* base,unsigned long long off,ULONG_PTR size,DWORD alloctype,DWORD prot,void* xparams,DWORD xcount){
    (void)xparams;(void)xcount;(void)proc;
    DWORD hi=(DWORD)(off>>32),lo=(DWORD)off;
    void* r=0;
    if(base)r=MapViewOfFileEx(mapping,prot,hi,lo,size,base);
    else r=MapViewOfFile(mapping,prot,hi,lo,size);
    return r;
}
static int __stdcall fix_UnmapViewOfFile2(HANDLE proc,void* base,DWORD flags){
    (void)proc;(void)flags;
    return UnmapViewOfFile(base);
}
static int __stdcall fix_IsWow64Process2(HANDLE h,unsigned short* pm,unsigned short* pn){
    (void)h;
    if(pm)*pm=0x8664;
    if(pn)*pn=0x8664;
    return 0;
}
static long __stdcall fix_GetThreadDescription(HANDLE h,WCHAR** pp){
    (void)h;(void)pp;
    return (long)0x80004001;
}
static long __stdcall fix_SetThreadDescription(HANDLE h,const WCHAR* p){
    (void)h;(void)p;
    return 0;
}
static DWORD __stdcall fix_DiscardVirtualMemory(void* base,ULONG_PTR size){
    (void)base;(void)size;
    return 0;
}
static DWORD __stdcall fix_OfferVirtualMemory(void* base,ULONG_PTR size,DWORD priority){
    (void)base;(void)size;(void)priority;
    return 0;
}
static DWORD __stdcall fix_ReclaimVirtualMemory(void* base,ULONG_PTR size){
    (void)base;(void)size;
    return 0;
}
/* growable function table stubs: report success; real registration skipped.
   JIT unwind info will be missing for these ranges -- acceptable risk:
   exceptions through those frames are rare. */
static DWORD __stdcall fix_RtlAddGrowableFunctionTable(void** table,void* entries,DWORD count,DWORD maxcount,ULONG_PTR lo,ULONG_PTR hi){
    (void)table;(void)entries;(void)count;(void)maxcount;(void)lo;(void)hi;
    return 0;
}
static void __stdcall fix_RtlDeleteGrowableFunctionTable(void* table){
    (void)table;
}
static void* __stdcall hook_GetProcAddress(HMODULE m,const char* name){
    void* r=g_orig_gpa(m,name);
    /* intercept handle/critical-section functions for win7 tolerance.
       covers dynamic resolution; static imports go through w7k32 overrides. */
    if(((ULONG_PTR)name>>16)!=0){
        if(strieq_a(name,"SetHandleInformation")&&orig_SHI)return (void*)fix_SetHandleInformation;
        if(strieq_a(name,"DuplicateHandle")&&orig_DH)return (void*)hook_DuplicateHandle;
        if(strieq_a(name,"CloseHandle"))return (void*)fix_CloseHandle;
        if(strieq_a(name,"NtCreateSection"))return (void*)fix_NtCreateSection;
        if(strieq_a(name,"NtDuplicateObject"))return (void*)hook_NtDuplicateObject;
        /* VirtualAlloc2/MapViewOfFile3/UnmapViewOfFile2 deliberately NOT provided:
           v8's CanAllocateSubspaces() feature-detects them and the win10 placeholder
           path is unimplementable in usermode on win7. Absence forces the working
           emulated-subspace path. */
        if(strieq_a(name,"IsWow64Process2"))return (void*)fix_IsWow64Process2;
        if(strieq_a(name,"GetThreadDescription"))return (void*)fix_GetThreadDescription;
        if(strieq_a(name,"SetThreadDescription"))return (void*)fix_SetThreadDescription;
        if(strieq_a(name,"DiscardVirtualMemory"))return (void*)fix_DiscardVirtualMemory;
        if(strieq_a(name,"OfferVirtualMemory"))return (void*)fix_OfferVirtualMemory;
        if(strieq_a(name,"ReclaimVirtualMemory"))return (void*)fix_ReclaimVirtualMemory;
        if(strieq_a(name,"RtlAddGrowableFunctionTable"))return (void*)fix_RtlAddGrowableFunctionTable;
        if(strieq_a(name,"RtlDeleteGrowableFunctionTable"))return (void*)fix_RtlDeleteGrowableFunctionTable;
    }
    if(!r){
        char lb[220];int n=0;const char*hh="0123456789abcdef";
        char mn[200];DWORD got=0;
        got=GetModuleFileNameA((HANDLE)m,mn,sizeof(mn)-1);
        int last=-1;
        if(got)for(DWORD i=0;i<got;i++)if(mn[i]=='\\')last=(int)i;
        for(int i=last+1;mn[i]&&n<100;i++)lb[n++]=mn[i];
        lb[n++]=' ';
        if(((ULONG_PTR)name>>16)==0){
            lb[n++]='#';
            for(int i=28;i>=0;i-=4)lb[n++]=hh[((DWORD)(ULONG_PTR)name>>i)&15];
        }else{
            CW7_MBI mq;int mok=0;
            if(VirtualQuery((void*)name,&mq,sizeof(mq))){
                DWORD pr=mq.Protect;
                if(mq.State==0x1000&&(pr==2||pr==4||pr==32||pr==64))mok=1;
            }
            if(mok)for(int k=0;name[k]&&n<200;k++){char ch=name[k];if(ch>=32&&ch<127)lb[n++]=ch;else break;}
            else{lb[n++]='?';for(int i=60;i>=0;i-=4)lb[n++]=hh[((ULONG_PTR)name>>i)&15];}
        }
        lb[n]=0;logline("gpafail",lb);
    }
    return r;
}
/* ---------- NtCreateSection win7 fix ----------
   win7 ignores security descriptors on unnamed sections; chromium validates
   them (win10 behavior) and cross-process shared memory/handles break. Give
   randomly-named backing to unnamed sections that carry an SD, like VxKex. */
typedef long (__stdcall *NTDUP_t)(HANDLE,HANDLE,HANDLE,HANDLE*,DWORD,DWORD,DWORD);
static NTDUP_t real_NtDuplicateObject;
static long __stdcall hook_NtDuplicateObject(HANDLE sp,HANDLE sh,HANDLE tp,HANDLE*th,DWORD acc,DWORD attrs,DWORD opt){
    if(!real_NtDuplicateObject){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)real_NtDuplicateObject=(NTDUP_t)GetProcAddress(nt,"NtDuplicateObject");
    }
    if(!real_NtDuplicateObject)return (long)0xC0000001;
    long r=real_NtDuplicateObject(sp,sh,tp,th,acc,attrs,opt);
    {
        DWORD self=GetCurrentProcessId();
        DWORD spid=sp?GetProcessId(sp):0;
        DWORD tpid=tp?GetProcessId(tp):0;
        int cross=(spid&&spid!=self)||(tpid&&tpid!=self);
        if(cross||r!=0){
            ULONGLONG info=((ULONGLONG)spid<<32)|(ULONGLONG)tpid;
            loghex3(r?"ntdupx":"ntdup-fail",(ULONGLONG)self,info,(ULONGLONG)(r?(ULONGLONG)r:(ULONGLONG)acc));
        }
    }
    return r;
}
static long __stdcall fix_NtCreateSection(HANDLE*out,DWORD access,CW7_OBJATTR*oa,void*maxsz,DWORD prot,DWORD attrs,HANDLE file){
    if(!real_NtCreateSection){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)real_NtCreateSection=(NTCS_t)GetProcAddress(nt,"NtCreateSection");
    }
    if(!real_NtCreateSection)return (long)0xC0000001;
    /* SEC_IMAGE_NO_EXECUTE=SEC_IMAGE|SEC_NOCACHE invalid on win7: strip NOCACHE */
    if((attrs&0x11000000)==0x11000000)attrs&=~0x10000000;
    CW7_OBJATTR newoa;
    CW7USTR newname;
    WCHAR namebuf[96];
    if(oa&&!oa->name&&oa->sd){
        unsigned long long rv=0;
        if(pRtlGenRandom)pRtlGenRandom(&rv,8);
        if(!rv){rv=(unsigned long long)(ULONG_PTR)out*2654435761u+GetCurrentProcessId()+(++nsecn*0x9e3779b9u);}
        int n=0;
        static const unsigned short prebuf[]={0x5c,'B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s',0x5c,'c','w','7','n','s','e','c',0};
        const unsigned short*pre=prebuf;
        for(int i=0;pre[i];i++)namebuf[n++]=pre[i];
        for(int s=60;s>=0;s-=4)namebuf[n++]=L"0123456789abcdef"[(rv>>s)&15];
        long seq=++nsecn;
        namebuf[n++]=L'x';
        for(int s=28;s>=0;s-=4)namebuf[n++]=L"0123456789abcdef"[(seq>>s)&15];
        namebuf[n]=0;
        newname.len=(unsigned short)(n*2);
        newname.maxlen=(unsigned short)((n+1)*2);
        newname.buf=namebuf;
        newoa=*oa;
        newoa.name=&newname;
        oa=&newoa;
    }
    return real_NtCreateSection(out,access,oa,maxsz,prot,attrs,file);
}

/* ---------- exit-path logging ----------
   child processes die silently without exceptions: log exit code plus a short
   return-address chain at every ExitProcess/RtlExitUserProcess so the death
   site becomes visible. */
typedef WORD (__stdcall *RCSBT_t)(DWORD,DWORD,void**,DWORD*);
static RCSBT_t pRtlCaptureStackBackTrace;
typedef void (__stdcall *EXITP_t)(UINT);
static EXITP_t real_ExitProcess;
typedef void (__stdcall *REUP_t)(void);
static void log_exit_path(const char* tag,UINT code){
    char cb[256];int n=0;const char*hh="0123456789abcdef";
    for(const char*p=tag;*p&&n<20;p++)cb[n++]=*p;
    cb[n++]=' ';
    for(int i=28;i>=0;i-=4)cb[n++]=hh[((DWORD)code>>i)&15];
    cb[n++]=' ';
    DWORD pid=GetCurrentProcessId();
    for(int i=28;i>=0;i-=4)cb[n++]=hh[(pid>>i)&15];
    cb[n]=0;logline("exit",cb);
    if(pRtlCaptureStackBackTrace){
        void* frames[12];
        WORD got=pRtlCaptureStackBackTrace(2,10,frames,0);
        char sb[400];int sn=0;
        for(int f=0;f<got&&f<10;f++){
            ULONG_PTR fa=(ULONG_PTR)frames[f];
            for(int i=60;i>=0;i-=4)sb[sn++]=hh[(fa>>i)&15];
            sb[sn++]=' ';
        }
        sb[sn]=0;logline("exitstack",sb);
    }
}
static void __stdcall hook_ExitProcess(UINT code){
    log_exit_path("exitproc",code);
    if(!real_ExitProcess){
        HMODULE k=GetModuleHandleW(L"kernel32.dll");
        real_ExitProcess=(EXITP_t)g_orig_gpa?((EXITP_t)((GPA_t)g_orig_gpa)(k,"ExitProcess")):0;
    }
    if(real_ExitProcess)real_ExitProcess(code);
    for(;;){}
}
static long reup_logged;
static void hook_all_exit_frames(UINT code){
    log_exit_path("rtlreup",code);
}
typedef HMODULE (__stdcall *LLW_t)(PCWSTR);
typedef HMODULE (__stdcall *LLXW_t)(PCWSTR,HANDLE,DWORD);
static LLW_t real_LLW;
static LLXW_t real_LLXW;
static void logmodname(const char*tag,PCWSTR nm,HMODULE r){
    char b[300];int n=0;
    const char*hh="0123456789abcdef";
    for(const char*p=tag;*p;p++)b[n++]=*p;
    b[n++]=' ';
    if(nm){for(int i=0;nm[i]&&n<200;i++){unsigned short c=nm[i];b[n++]=(c>=32&&c<127)?(char)c:'?';}}
    b[n++]=' ';
    ULONG_PTR v=(ULONG_PTR)r;
    for(int i=60;i>=0;i-=4)b[n++]=hh[(int)((v>>i)&15)];
    b[n++]=' ';DWORD e=GetLastError();
    for(int i=28;i>=0;i-=4){int d=(int)((e>>i)&15);b[n++]=hh[d];}
    HANDLE hf=CreateFileW(L"C:/w7logs/win7fix-log.txt",0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    b[n++]=13;b[n++]=10;
    DWORD w;WriteFile(hf,b,n,&w,0);
    CloseHandle(hf);
}
static HMODULE __stdcall hook_LoadLibraryW(PCWSTR nm){
    HMODULE r=real_LLW?real_LLW(nm):0;
    logmodname("llw",nm,r);
    return r;
}
static HMODULE __stdcall hook_LoadLibraryExW(PCWSTR nm,HANDLE hf,DWORD fl){
    HMODULE r=real_LLXW?real_LLXW(nm,hf,fl):0;
    logmodname("llxw",nm,r);
    return r;
}
static void hook_gpa_in_imports(ULONG_PTR base){
    DWORD nth=nt_headers_off(base);
    if(nt_nthcheck(base,nth))return;
    ULONG_PTR opt=base+nth+0x18;
    DWORD img_size=*(DWORD*)(opt+0x38);
    DWORD imp_rva=*(DWORD*)(opt+0x70+8);
    if(!imp_rva||imp_rva>=img_size)return;
    DWORD* dd=(DWORD*)(base+imp_rva);
    for(;dd[3];dd+=5){
        const char* dll=(const char*)(base+dd[3]);
        ULONGLONG* iat=(ULONGLONG*)(base+dd[4]);
        ULONGLONG* in=(ULONGLONG*)(base+(dd[0]?dd[0]:dd[4]));
        for(int i=0;in[i];i++){
            ULONGLONG ent=in[i];
            if(ent&0x8000000000000000ULL)continue;
            if((DWORD)ent>=img_size)continue;
            const char* nm=(const char*)(base+(DWORD)ent)+2;
            if(strieq_a(nm,"GetProcAddress")){
                if(!g_orig_gpa)g_orig_gpa=(GPA_t)(ULONG_PTR)iat[i];
                DWORD old;
                if(VirtualProtect(&iat[i],8,PAGE_EXECUTE_READWRITE,&old)){
                    iat[i]=(ULONGLONG)(ULONG_PTR)hook_GetProcAddress;
                    VirtualProtect(&iat[i],8,old,&old);
                    logline("gpahook",dll);
                }
            }else if(strieq_a(nm,"ExitProcess")){
                DWORD old;
                if(VirtualProtect(&iat[i],8,PAGE_EXECUTE_READWRITE,&old)){
                    if(!real_ExitProcess)real_ExitProcess=(EXITP_t)(ULONG_PTR)iat[i];
                    iat[i]=(ULONGLONG)(ULONG_PTR)hook_ExitProcess;
                    VirtualProtect(&iat[i],8,old,&old);
                    logline("exit-hook",dll);
                }
            }else if(strieq_a(nm,"NtCreateSection")&&dll[0]=='n'){
                DWORD old;
                if(VirtualProtect(&iat[i],8,PAGE_EXECUTE_READWRITE,&old)){
                    iat[i]=(ULONGLONG)(ULONG_PTR)fix_NtCreateSection;
                    VirtualProtect(&iat[i],8,old,&old);
                    logline("ntcs-hook",dll);
                }
            }else if(strieq_a(nm,"NtDuplicateObject")&&dll[0]=='n'){
                DWORD old;
                if(VirtualProtect(&iat[i],8,PAGE_EXECUTE_READWRITE,&old)){
                    if(!real_NtDuplicateObject)real_NtDuplicateObject=(NTDUP_t)(ULONG_PTR)iat[i];
                    iat[i]=(ULONGLONG)(ULONG_PTR)hook_NtDuplicateObject;
                    VirtualProtect(&iat[i],8,old,&old);
                    logline("ntdup-hook",dll);
                }
            }
        }
    }
}

static void* eat_get(ULONG_PTR base,const char* fname){
    DWORD nth=nt_headers_off(base);
    if(nt_nthcheck(base,nth))return 0;
    ULONG_PTR opt=base+nth+0x18;
    DWORD exprva=*(DWORD*)(opt+0x70);
    if(!exprva)return 0;
    DWORD* ed=(DWORD*)(base+exprva);
    DWORD nname=ed[6];
    DWORD eatrva=ed[7],nptrva=ed[8],notrva=ed[9];
    DWORD* npt=(DWORD*)(base+nptrva);
    unsigned short* no=(unsigned short*)(base+notrva);
    ULONGLONG* eat=(ULONGLONG*)(base+eatrva);
    for(DWORD i=0;i<nname;i++){
        const char* nm=(const char*)(base+npt[i]);
        if(strieq_a(nm,fname))return (void*)(ULONG_PTR)eat[no[i]];
    }
    return 0;
}
static void install_gpa_hooks(void){
    /* EAT patching is impossible (32-bit RVA entries) and corrupted memory;
       per-module IAT hooking in hook_gpa_in_imports is the correct mechanism. */
    logline("gpahook","iat-only");
}

static void patch_delay_imports(ULONG_PTR base){

    DWORD nth=nt_headers_off(base);
    if(nt_nthcheck(base,nth))return;
    ULONG_PTR opt=base+nth+0x18;
    DWORD img_size=*(DWORD*)(opt+0x38); /* SizeOfImage */
    DWORD dd_rva=*(DWORD*)(opt+0x70+IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT*8);
    if(!dd_rva||dd_rva>=img_size)return;
    DelayDesc* dd=(DelayDesc*)rva2ptr(base,dd_rva);
    for(;dd->rvaDllName;dd++){
        /* honor dlattrRva: when clear, fields are VAs not RVAs */
        int isrva=dd->grAttrs&1;
        ULONGLONG nm=dd->rvaDllName,ia=dd->rvaIAT,in=dd->rvaINT;
        if(isrva){
            if(nm>=img_size||ia>=img_size||in>=img_size){logline("scan","skip-oob");break;}
        }
        const char* dll=(const char*)(isrva?rva2ptr(base,(DWORD)nm):(void*)(ULONG_PTR)nm);
        ULONGLONG* iat=(ULONGLONG*)(isrva?rva2ptr(base,(DWORD)ia):(void*)(ULONG_PTR)ia);
        ULONGLONG* intrva=(ULONGLONG*)(isrva?rva2ptr(base,(DWORD)in):(void*)(ULONG_PTR)in);

        for(int i=0;intrva[i];i++){
            ULONGLONG ent=intrva[i];
            if(ent&0x8000000000000000ULL)continue;
            if(isrva&&(DWORD)ent>=img_size)continue;
            const char* name=(const char*)(isrva?rva2ptr(base,(DWORD)ent):(void*)(ULONG_PTR)ent)+2;
            static int g_border_on=-2;
            if(g_border_on==-2)g_border_on=env_flag("W7BORDER");
            FixEntry* tbl=g_border_on?g_fixes_border:g_fixes;
            for(FixEntry* f=tbl;f->dll;f++){
                if(strieq_ascii(dll,f->dll)&&strieq_ascii(name,f->name)){
                    DWORD old;
                    if(VirtualProtect(&iat[i],8,PAGE_EXECUTE_READWRITE,&old)){
                        iat[i]=(ULONGLONG)(ULONG_PTR)f->impl;
                        VirtualProtect(&iat[i],8,old,&old);
                        logline("delayfix",f->name);
                    }
                    break;
                }
            }
        }
    }
}



/* find module containing fault address via VirtualQuery AllocationBase */
__declspec(dllimport) DWORD __stdcall GetModuleFileNameA(HANDLE,char*,DWORD);
static void log_fault_module(ULONG_PTR fa){
    char mb[300];int n=0;const char*h="0123456789abcdef";
    CW7_MBI mbi;
    if(!VirtualQuery((void*)fa,&mbi,sizeof(mbi))){logline("faultmod","vq?");return;}
    DWORD got=GetModuleFileNameA((HANDLE)mbi.AllocationBase,mb,sizeof(mb)-1);
    if(!got){logline("faultmod","gmfn?");return;}
    int last=-1;for(DWORD i=0;i<got;i++)if(mb[i]=='\\')last=(int)i;
    char namebuf[300];int nn=0;
    for(int i=last+1;mb[i]&&nn<200;i++)namebuf[nn++]=mb[i];
    namebuf[nn++]='+';namebuf[nn++]='0';namebuf[nn++]='x';
    ULONG_PTR off=fa-(ULONG_PTR)mbi.AllocationBase;
    int started=0;
    for(int i=60;i>=0;i-=4){int d=(off>>i)&15;if(d||started||i==0){namebuf[nn++]=h[d];started=1;}}
    namebuf[nn]=0;
    logline("faultmod",namebuf);
}

/* if the faulting int3 was preceded by 'call qword [rip+disp]' or 'test al,al',
   resolve the indirect call target to module+offset for diagnosis */
static void log_indirect_target(ULONG_PTR fa){
    unsigned char* p=(unsigned char*)fa;
    /* scan back up to 0x20 bytes for 'ff 15' (call qword [rip+disp]).
       bounds-guarded: validate each candidate page with VirtualQuery first */
    for(int back=6;back<=0x20;back++){
        unsigned char* ip=p-back;
        if((ULONG_PTR)ip<0x10000)break;
        {CW7_MBI mq4;if(!VirtualQuery(ip,&mq4,sizeof(mq4))||mq4.State!=0x1000||(mq4.Protect&1)||(mq4.Protect&0x100))break;}
        if(ip[0]==0xff&&ip[1]==0x15){
            long disp=*(long*)(ip+2);
            ULONG_PTR slot=(ULONG_PTR)(ip+6)+disp;
            if((ULONG_PTR)slot<0x10000)break;
            {CW7_MBI mq5;if(!VirtualQuery((void*)slot,&mq5,sizeof(mq5))||mq5.State!=0x1000)break;}
            ULONG_PTR tgt=*(ULONG_PTR*)slot;
            char cb[160];int n=0;const char*h="0123456789abcdef";
            cb[n++]='s';cb[n++]='l';cb[n++]='t';cb[n++]='=';
            for(int i=60;i>=0;i-=4)cb[n++]=h[(slot>>i)&15];
            cb[n++]=' ';cb[n++]='v';cb[n++]='=';
            for(int i=60;i>=0;i-=4)cb[n++]=h[(tgt>>i)&15];
            cb[n]=0;logline("icallee",cb);
            /* identify module of tgt */
            CW7_MBI mbi;
            if(VirtualQuery((void*)tgt,&mbi,sizeof(mbi))){
                char mb[200];
                DWORD got=GetModuleFileNameA((HANDLE)mbi.AllocationBase,mb,sizeof(mb)-1);
                if(got){
                    int last=-1;for(DWORD i=0;i<got;i++)if(mb[i]=='\\')last=(int)i;
                    char nb[220];int nn=0;
                    for(int i=last+1;mb[i]&&nn<150;i++)nb[nn++]=mb[i];
                    nb[nn++]='+';
                    ULONG_PTR off=tgt-(ULONG_PTR)mbi.AllocationBase;
                    int started=0;
                    for(int i=60;i>=0;i-=4){int d=(off>>i)&15;if(d||started||i==0){nb[nn++]=h[d];started=1;}}
                    nb[nn]=0;logline("icalleemod",nb);
                }
            }
            return;
        }
    }
}

/* crude stack walk: scan stack region for values that look like code addresses,
   resolve each to module+offset */
__declspec(dllimport) ULONG_PTR __stdcall GetCurrentThreadId(void);
static void log_stack(ULONG_PTR ctxrsp){
    const char*h="0123456789abcdef";
    int logged=0;
    for(int i=0;i<0x800&&logged<10;i+=8){
        ULONG_PTR v=*(ULONG_PTR*)(ctxrsp+i);
        if(v<0x10000||v>(ULONG_PTR)0x800000000000ULL)continue;
        CW7_MBI mbi;
        if(!VirtualQuery((void*)v,&mbi,sizeof(mbi)))continue;
        if(!(mbi.Protect&0xf0))continue; /* executable pages only */
        char mb[260];
        DWORD got=GetModuleFileNameA((HANDLE)mbi.AllocationBase,mb,sizeof(mb)-1);
        if(!got)continue;
        int last=-1;for(DWORD j=0;j<got;j++)if(mb[j]=='\\')last=(int)j;
        char nb[280];int nn=0;
        nb[nn++]='r';nb[nn++]='t';
        for(int j=0;j<4;j++)nb[nn++]=h[(i>>(12-4*j))&15];
        nb[nn++]=' ';
        for(int j=last+1;mb[j]&&nn<200;j++)nb[nn++]=mb[j];
        nb[nn++]='+';
        ULONG_PTR off=v-(ULONG_PTR)mbi.AllocationBase;
        int started=0;
        for(int j=60;j>=0;j-=4){int d=(off>>j)&15;if(d||started||j==0){nb[nn++]=h[d];started=1;}}
        nb[nn]=0;logline("stk",nb);
        logged++;
    }
}

/* targeted diagnostic: for the known int3 at chrome.dll+0x19ffbb0, the callee was
   loaded from a global fnptr at image+0x28d69a0 - read and resolve it live */
static void diag_global_callee(ULONG_PTR fa){
    CW7_MBI mbi;
    if(!VirtualQuery((void*)fa,&mbi,sizeof(mbi)))return;
    ULONG_PTR base=(ULONG_PTR)mbi.AllocationBase;
    char mb[260];
    DWORD got=GetModuleFileNameA((HANDLE)base,mb,sizeof(mb)-1);
    if(!got)return;
    int last=-1;for(DWORD i=0;i<got;i++)if(mb[i]=='\\')last=(int)i;
    if(last<0)return;
    if(!strieq_a(mb+last+1,"chrome.dll"))return;
    /* also log __security_cookie global (chrome.dll+0x125cd040) and cmdline */
    {
        ULONG_PTR ck=*(ULONG_PTR*)(base+0x125cd040);
        char kb[64];int kn=0;const char*hh="0123456789abcdef";
        kb[kn++]='k';
        for(int i=60;i>=0;i-=4)kb[kn++]=hh[(ck>>i)&15];
        kb[kn]=0;logline("cookie",kb);
    }
    {
        const char* cl=GetCommandLineA();
        if(cl){char lb[220];int ln=0;for(;cl[ln]&&ln<200;ln++)lb[ln]=cl[ln];lb[ln]=0;logline("crashcmd",lb);}
    }
    ULONG_PTR off=fa-base;
    ULONG_PTR callee=0;
    if(off==0xe5910a){
        callee=*(ULONG_PTR*)(base+0x12743d70);
    }else if(off>=0x19ffb00&&off<=0x19ffc00){
        callee=*(ULONG_PTR*)(base+0x1076dfa0);
    }else{
        return;
    }
    char cb[64];int n=0;const char*h="0123456789abcdef";
    cb[n++]='g';cb[n++]='c';
    for(int i=60;i>=0;i-=4)cb[n++]=h[(callee>>i)&15];
    cb[n]=0;logline("gcallee",cb);
    /* resolve module of callee */
    CW7_MBI m2;
    if(VirtualQuery((void*)callee,&m2,sizeof(m2))){
        char mb2[260];
        DWORD g2=GetModuleFileNameA((HANDLE)m2.AllocationBase,mb2,sizeof(mb2)-1);
        if(g2){
            int l2=-1;for(DWORD i=0;i<g2;i++)if(mb2[i]=='\\')l2=(int)i;
            char nb[280];int nn=0;
            for(int i=l2+1;mb2[i]&&nn<200;i++)nb[nn++]=mb2[i];
            nb[nn++]='+';
            ULONG_PTR o2=callee-(ULONG_PTR)m2.AllocationBase;
            int st=0;
            for(int i=60;i>=0;i-=4){int d=(o2>>i)&15;if(d||st||i==0){nb[nn++]=h[d];st=1;}}
            nb[nn]=0;logline("gcalleemod",nb);
        }
    }
}

/* vectored exception handler: log delay-load failure details (dll+function) */
static LONG __stdcall veh_delaylog(EXCPTRS* ep){
    DWORD code=ep->rec->code;
    if(code==0x40010006UL)return 0; /* DBG_PRINTEXCEPTION_C noise */
    ULONG_PTR fa0=(ULONG_PTR)ep->rec->addr;
    {char cb[64];int n=0;const char*h="0123456789abcdef";cb[n++]='e';cb[n++]='x';cb[n++]='c';
     for(int i=28;i>=0;i-=4)cb[n++]=h[(code>>i)&15];
     cb[n++]='@';
     ULONG_PTR fa=fa0;
     for(int i=60;i>=0;i-=4)cb[n++]=h[(fa>>i)&15];
     cb[n]=0;logline("veh",cb);}
    log_fault_module(fa0);
    log_indirect_target(fa0);
    diag_global_callee(fa0);
    /* dump exception parameters for all exceptions */
    if(ep->rec&&ep->rec->nparams){
        char pb[150];int pn=0;const char* hx="0123456789abcdef";
        for(ULONG i2=0;i2<ep->rec->nparams&&i2<6;i2++){
            ULONG_PTR v=ep->rec->info[i2];
            pb[pn++]='p';pb[pn++]=(char)('0'+i2);pb[pn++]=':';
            for(int s2=60;s2>=0;s2-=4)pb[pn++]=hx[(v>>s2)&15];
            pb[pn++]=' ';
            if(v>0x10000&&v<0x00007fffffffffff){
                CW7_MBI mq2;
                if(VirtualQuery((void*)v,&mq2,sizeof(mq2))&&mq2.State==0x1000&&mq2.Protect!=1&&!(mq2.Protect&0x100)){
                    const char* sp2=(const char*)v;
                    int ok2=1;
                    for(int k2=0;k2<5;k2++){char ch=sp2[k2];if(ch<32||ch>=127){ok2=0;break;}}
                    if(ok2){for(int k2=0;k2<60;k2++){char ch=sp2[k2];if(ch>=32&&ch<127)pb[pn++]=ch;else break;}}
                }
            }
            pb[pn++]=' ';
        }
        pb[pn]=0;logline("excparams",pb);
        {
            static int cb_done;
            if(!cb_done){cb_done=1;
                HMODULE cb2=GetModuleHandleW(L"chrome.dll");
                char cbb[80];int cbn=0;const char*hx3="0123456789abcdef";
                const char*pre4="cbase ";while(*pre4)cbb[cbn++]=*pre4++;
                ULONG_PTR cv=(ULONG_PTR)cb2;
                for(int s3=60;s3>=0;s3-=4)cbb[cbn++]=hx3[(cv>>s3)&15];
                cbb[cbn++]=' ';
                HMODULE kb2=GetModuleHandleW(L"kernel32.dll");
                cv=(ULONG_PTR)kb2;
                for(int s3=60;s3>=0;s3-=4)cbb[cbn++]=hx3[(cv>>s3)&15];
                cbb[cbn]=0;logline("cbase",cbb);
            }
        }
        /* hex dump memory at each pointer param: reveals CHECK info structs */
        for(ULONG i3=0;i3<ep->rec->nparams&&i3<6;i3++){
            ULONG_PTR v2=ep->rec->info[i3];
            if(v2<=0x10000||v2>=0x00007fffffffffff)continue;
            CW7_MBI mq3;
            if(!VirtualQuery((void*)v2,&mq3,sizeof(mq3))||mq3.State!=0x1000)continue;
            ULONG_PTR rbase=(ULONG_PTR)mq3.BaseAddress;
            ULONG_PTR rsize=(ULONG_PTR)mq3.RegionSize;
            if(v2+96>rbase+rsize)continue;
            char hb[240];int hn=0;const char*hx2="0123456789abcdef";
            const char*pre3="memdump p";while(*pre3)hb[hn++]=*pre3++;
            hb[hn++]=(char)('0'+i3);hb[hn++]=' ';
            unsigned char*mp=(unsigned char*)v2;
            for(int k3=0;k3<96;k3++){
                hb[hn++]=hx2[(mp[k3]>>4)&15];hb[hn++]=hx2[mp[k3]&15];
                if((k3&3)==3)hb[hn++]=' ';
                if(hn>220)break;
            }
            hb[hn]=0;logline("memdump",hb);
        }
    }
    if(ep->ctx){
        ULONG_PTR rsp=*(ULONG_PTR*)((char*)ep->ctx+0x98); /* CONTEXT.Rsp x64 */
        log_stack(rsp);
        /* GS-cookie truth test: at the faulting epilogue, verify [rsp+0x68]^rsp vs cookie */
        if(code==0x80000003UL){
            /* dump CHECK source string: chrome CHECK stubs keep rsi -> info
               struct {file@0x18, line@0x40} */
            /* dump every GP register + any ansi string it points to */
            {
              static const char* rn[]={"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                "r8 ","r9 ","r10","r11","r12","r13","r14","r15"};
              const char* hh2="0123456789abcdef";
              for(int r=0;r<16;r++){
                ULONG_PTR v=*(ULONG_PTR*)((char*)ep->ctx+0x78+r*8);
                char rb2[120];int rn2=0;
                rb2[rn2++]=rn[r][0];rb2[rn2++]=rn[r][1];rb2[rn2++]=rn[r][2];rb2[rn2++]=':';
                for(int i=60;i>=0;i-=4)rb2[rn2++]=hh2[(v>>i)&15];
                rb2[rn2++]=' ';
                if(v>0x10000&&v<0x00007fffffffffff){
                  const char* s=(const char*)v;
                  CW7_MBI mq;
                  int rdbl=VirtualQuery((void*)v,&mq,sizeof(mq))&&mq.State==0x1000&&mq.Protect!=1&&mq.Protect!=0x10&&!(mq.Protect&0x100);
                  if(rdbl){
                    int printable=1;
                    for(int k=0;k<6;k++){char ch=s[k];if(ch<32||ch>=127){printable=0;break;}}
                    if(printable){
                      for(int k=0;k<90;k++){char ch=s[k];if(ch>=32&&ch<127)rb2[rn2++]=ch;else break;}
                    }else{
                      ULONG_PTR p2=*(ULONG_PTR*)v;
                      if(p2>0x10000&&p2<0x00007fffffffffff){
                        CW7_MBI mq2;
                        int rd2=VirtualQuery((void*)p2,&mq2,sizeof(mq2))&&mq2.State==0x1000&&mq2.Protect!=1&&mq2.Protect!=0x10&&!(mq2.Protect&0x100);
                        if(rd2){
                          const char* s2=(const char*)p2;
                          int ok=1;
                          for(int k=0;k<6;k++){char ch=s2[k];if(ch<32||ch>=127){ok=0;break;}}
                          if(ok){rb2[rn2++]='*';for(int k=0;k<88;k++){char ch=s2[k];if(ch>=32&&ch<127)rb2[rn2++]=ch;else break;}}
                        }
                      }
                    }
                  }
                }
                rb2[rn2]=0;logline("reg",rb2);
              }
            }
            CW7_MBI mb3;
            if(VirtualQuery((void*)fa0,&mb3,sizeof(mb3))){
                ULONG_PTR base=(ULONG_PTR)mb3.AllocationBase;
                ULONG_PTR off=fa0-base;
                if(off==0xe5910a){
                    /* CONTEXT: rax@0x78 rcx@0x80 rdx@0x88 rbx@0x90 rsp@0x98 */
                    ULONG_PTR rax=*(ULONG_PTR*)((char*)ep->ctx+0x78);
                    ULONG_PTR rcx=*(ULONG_PTR*)((char*)ep->ctx+0x80);
                    ULONG_PTR ck=*(ULONG_PTR*)(base+0x125cd040);
                    char kb[120];int kn=0;const char*hh="0123456789abcdef";
                    kb[kn++]='r';kb[kn++]='a';
                    for(int i=60;i>=0;i-=4)kb[kn++]=hh[(rax>>i)&15];
                    kb[kn++]=' ';
                    for(int i=60;i>=0;i-=4)kb[kn++]=hh[(rcx>>i)&15];
                    kb[kn++]=' ';
                    for(int i=60;i>=0;i-=4)kb[kn++]=hh[(ck>>i)&15];
                    kb[kn]=0;logline("gscmp",kb);
                }
            }
        }
    }
    if(code==0xC0000139UL){
        /* entrypoint not found: params carry dll + function name pointers */
        const char* hx="0123456789abcdef";
        char pb[128];int pn=0;
        for(int i=0;i<4&&(ULONG)i<ep->rec->nparams;i++){
            ULONG_PTR v=ep->rec->info[i];
            pb[pn++]='p';pb[pn++]=(char)('0'+i);pb[pn++]='=';
            for(int s=60;s>=0;s-=4)pb[pn++]=hx[(v>>s)&15];
            pb[pn++]=' ';
            /* try as ansi string */
            const char* sp=(const char*)v;
            int ok=1;
            if(((v>>48)&0xffff)){ok=0;}
            if(ok){
                for(int k=0;k<48;k++){
                    char ch=sp[k];
                    if(ch==0){if(k>2){pb[pn++]='"';for(int j=0;j<k;j++)pb[pn++]=sp[j];pb[pn++]='"';}break;}
                    if(ch<32||ch>=127){ok=0;break;}
                }
            }
        }
        pb[pn]=0;logline("entrypt",pb);
    }
    if(code==0xC06D007EUL||code==0xC06D007FUL){
        /* ExceptionInformation[0] -> _DelayLoadInfo:
           DWORD cb; PCImgDelayDescr pidd; FARPROC* ppfn; PCSZ szDll;
           union dlp { DWORD ord; const char* name; } */
        ULONG_PTR p=ep->rec->nparams?ep->rec->info[0]:0;
        if(p){
            const char* dll=*(const char**)(p+8+8+8); /* cb+pidd+ppfn then szDll */
            /* careful layout: cb(4)+pad(4) x64 align: pidd at +8, ppfn at +16, szDll at +24, dlp at +32 */
            dll=*(const char**)(p+24);
            ULONG_PTR dlp=*(ULONG_PTR*)(p+32);
            int byname=(dlp&1)==0; /* heuristic; actual: lowest bit of ord flag? safer: try reading */
            char fbuf[128];int n=0;
            const char* fn=(const char*)dlp;
            /* attempt name read */
            if(fn){
                for(int i=0;i<120;i++){char ch=fn[i];if(ch>=32&&ch<127)fbuf[n++]=ch;else break;}
                fbuf[n]=0;
                logline(code==0xC06D007EUL?"CRASH-module":"CRASH-function",dll?dll:"?");
                logline("CRASH-import",fbuf);
            }else{
                logline(code==0xC06D007EUL?"CRASH-module":"CRASH-function",dll?dll:"?");
            }
        }
    }
    return 0; /* EXCEPTION_CONTINUE_SEARCH */
}


/* ---------- command line augmentation via PEB rewrite ----------
   No hooks: replace the process command line buffer before any chrome
   code runs (we execute in version.dll DllMain, ahead of everything). */
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) void* __stdcall HeapAlloc(HANDLE,DWORD,SIZE_T);

static const unsigned short EXTRA_W[]={
' ','-','-','e','n','a','b','l','e','-','f','e','a','t','u','r','e','s','=',
'O','p','t','i','m','i','z','a','t','i','o','n','H','i','n','t','s',',',
'O','n','D','e','v','i','c','e','A','i','D','e','f','a','u','l','t','E','n','a','b','l','e','d',',','G','l','i','c',',','N','e','t','w','o','r','k','S','e','r','v','i','c','e','I','n','P','r','o','c','e','s','s','2',
' ','-','-','e','n','a','b','l','e','-','u','n','s','a','f','e','-','w','e','b','g','p','u',
' ','-','-','u','s','e','-','w','e','b','g','p','u','-','a','d','a','p','t','e','r','=','s','w','i','f','t','s','h','a','d','e','r',
' ','-','-','e','n','a','b','l','e','-','u','n','s','a','f','e','-','s','w','i','f','t','s','h','a','d','e','r',
' ','-','-','u','s','e','-','g','l','=','a','n','g','l','e',
' ','-','-','u','s','e','-','a','n','g','l','e','=','s','w','i','f','t','s','h','a','d','e','r',
' ','-','-','h','i','d','e','-','c','r','a','s','h','-','r','e','s','t','o','r','e','-','b','u','b','b','l','e',0};

static int contains_w(const unsigned short* hay,const char* needle){
    for(;*hay;hay++){
        const char*n=needle;const unsigned short*h=hay;
        while(*n&&*h==(unsigned short)*n){n++;h++;}
        if(!*n)return 1;
    }
    return 0;
}

/* UNICODE_STRING at RTL_USER_PROCESS_PARAMETERS+0x70 (x64).
   PEB at gs:[0x60]; ProcessParameters at PEB+0x20 */
static void augment_peb_commandline(void){
    ULONG_PTR peb;
    __asm__ volatile("movq %%gs:0x60,%0":"=r"(peb));
    if(!peb){logline("pebfix","nopeb");return;}
    ULONG_PTR rupp=*(ULONG_PTR*)(peb+0x20);
    if(!rupp){logline("pebfix","norupp");return;}
    /* UNICODE_STRING CommandLine at rupp+0x70: len@0x70 maxlen@0x72 buffer@0x78 */
    unsigned short len=*(unsigned short*)(rupp+0x70);
    unsigned short** pbuf=(unsigned short**)(rupp+0x78);
    unsigned short* buf=*pbuf;
    if(!buf||!len){logline("pebfix","nocmd");return;}
    unsigned int nch=len/2;
    if(contains_w(buf,"--type=")){
        logline("pebfix","subprocess-skip");
        return;
    }
    if(contains_w(buf,"--enable-unsafe-webgpu")){logline("pebfix","already");return;}
    int el=0;while(EXTRA_W[el])el++;
    unsigned int total=nch+el+1;
    unsigned short* nb=(unsigned short*)HeapAlloc(GetProcessHeap(),0,total*2);
    if(!nb){logline("pebfix","nomem");return;}
    unsigned int i;
    for(i=0;i<nch;i++)nb[i]=buf[i];
    for(int j=0;j<el;j++)nb[i++]=(unsigned short)EXTRA_W[j];
    nb[i]=0;
    *pbuf=nb;
    *(unsigned short*)(rupp+0x70)=(unsigned short)(i*2);
    *(unsigned short*)(rupp+0x72)=(unsigned short)(total*2);
    logline("pebfix","applied");
    /* log the tail of the rewritten command line for verification */
    {char tb[300];int tn=0;unsigned int start=(i>220)?(i-220):0;
     for(unsigned int k=start;k<i&&tn<280;k++){unsigned short c=nb[k];tb[tn++]=(char)(c<128?c:'?');}
     tb[tn]=0;logline("pebtail",tb);}
}

/* ---------- command line augmentation (invisible feature flags) ---------- */
/* ---------- worker thread ---------- */
static unsigned short wchrome[]={'c','h','r','o','m','e','.','d','l','l',0};

__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableA(const char*,char*,DWORD);
static int env_flag(const char* name){
    DWORD x=GetEnvironmentVariableA(name,0,0);
    return x>0?1:0;
}
static int getenv_dbg(void){
    static int v=-1;
    if(v<0){DWORD x=GetEnvironmentVariableA("W7DBG_TOKEN",0,0);v=(x>0)?1:0;}
    return v;
}
static void log_own_token(void){
    char* cmd=GetCommandLineA();
    if(!cmd||!cstrstr(cmd,"--type=")){logline("token","browser-skip");return;}
    char* tp=cstrstr(cmd,"--type=");
    char tn[32];int i=0;
    for(char* q=tp+7;*q&&*q!=' '&&*q!='"'&&i<30;q++)tn[i++]=*q;
    tn[i]=0;
    HANDLE tok=0;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&tok)){logline("token","openfail");return;}
    DWORD il=0,sz=0;
    DWORD ml=0;
    if(GetTokenInformation(tok,TokenIntegrityLevel,0,0,&sz)){
        /* should not happen */
    }
    if(GetLastError()==122){
        void* ib=HeapAlloc(GetProcessHeap(),0,sz);
        if(GetTokenInformation(tok,TokenIntegrityLevel,ib,sz,&sz)){
            /* TOKEN_MANDATORY_LABEL {SID_AND_ATTRIBUTES{PSID;DWORD}} */
            unsigned char* sid=(unsigned char*)*(void**)((char*)ib);
            DWORD cnt=sid[1];
            ml=*(DWORD*)((char*)sid+8+(cnt-1)*4);
        }
    }
    DWORD isac=0xFFFFFFFF,sz2=4;
    GetTokenInformation(tok,TokenIsAppContainer,&isac,4,&sz2);
    char ln[160];int p=0;
    const char* pr="type=";while(*pr)ln[p++]=*pr++;
    for(char* q=tn;*q;q++)ln[p++]=*q;
    pr=" IL=0x";while(*pr)ln[p++]=*pr++;
    const char* hx="0123456789abcdef";
    for(int s=28;s>=0;s-=4)ln[p++]=hx[(ml>>s)&15];
    pr=" appc=";while(*pr)ln[p++]=*pr++;
    if(isac==0xFFFFFFFF)ln[p++]='?';else ln[p++]=(char)('0'+(isac%10));
    ln[p]=0;
    logline("token",ln);
    CloseHandle(tok);
}

static DWORD __stdcall worker(void* arg){
    (void)arg;
    if(getenv_dbg()) log_own_token();
    HMODULE h=NULL;
    for(int i=0;i<4800;i++){
        h=GetModuleHandleW(wchrome);
        if(h)break;
        Sleep(25);
    }
    if(!h){logline("worker","chromedll-not-found");return 0;}
    logline("worker","chromedll-found");
    /* EXPERIMENT: annotation-format function chrome.dll+0xb3d0920 iterates a
       never-initialized ring on win7; neutralize it by returning immediately. */
    {
        unsigned char* p=(unsigned char*)h+0xb3d0920;
        DWORD old;
        if(VirtualProtect(p,8,PAGE_EXECUTE_READWRITE,&old)){
            p[0]=0x31;p[1]=0xc0;p[2]=0xc3; /* xor eax,eax; ret */
            VirtualProtect(p,8,old,&old);
            logline("expfix","annofmt-off");
        }
    }
#ifndef TESTBASE
    patch_delay_imports((ULONG_PTR)h);
    hook_gpa_in_imports((ULONG_PTR)h);
#endif
    /* note: scanning chrome.exe/chrome_elf delay tables crashes with AV on
       some processes; chrome.dll covers the overwhelming majority of missing
       win8+/win10+ delay-loads, so we deliberately scan only it. */
    return 0;
}

static int image_is_chrome(void){
    unsigned short path[520];
    DWORD n=GetModuleFileNameW(NULL,(PWSTR)path,520);
    const char*want="chrome.exe";
    int wl=10;
    if(!n||n<(DWORD)wl)return 0;
    int base=(int)n-wl;
    for(int i=0;i<wl;i++){
        unsigned short c=path[base+i];
        if(c>='A'&&c<='Z')c=(unsigned short)(c+32);
        if(c!=(unsigned short)want[i])return 0;
    }
    return 1;
}


/* ---------- windows version spoofing (10.0.19045) ----------
   RtlGetVersion/GetVersionEx on win7 read the PEB fields, so overwriting
   them spoofs the version for the whole process with zero hooks. */
static void spoof_peb_version(void){
    ULONG_PTR peb;
    __asm__ volatile("movq %%gs:0x60,%0":"=r"(peb));
    if(!peb)return;
    *(DWORD*)(peb+0x118)=10;      /* OSMajorVersion */
    *(DWORD*)(peb+0x11c)=0;       /* OSMinorVersion  */
    *(unsigned short*)(peb+0x120)=(unsigned short)19045; /* OSBuildNumber */
    logline("verspoof","applied");
}

typedef long (__stdcall *NQO2T)(HANDLE,ULONG,void*,ULONG,void*);
__declspec(dllimport) BOOL __stdcall GetHandleInformation(HANDLE,DWORD*);
__declspec(dllimport) HANDLE __stdcall CreateEventW(void*,BOOL,BOOL,const unsigned short*);
/* diagnostic: for child processes, validate numeric handles embedded in the
   command line (mojo pipe handles, inheritance). win7 handle-inheritance
   breakage shows up here as invalid handles. */
static void probe_cmdline_handles(void){
    ULONG_PTR peb;
    __asm__ volatile("movq %%gs:0x60,%0":"=r"(peb));
    if(!peb)return;
    ULONG_PTR rupp=*(ULONG_PTR*)(peb+0x20);
    if(!rupp)return;
    unsigned short len=*(unsigned short*)(rupp+0x70);
    unsigned short* buf=*(unsigned short**)(rupp+0x78);
    if(!buf||!len)return;
    unsigned int nch=len/2;
    static NQO2T nqo2;
    if(!nqo2){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)nqo2=(NQO2T)GetProcAddress(nt,"NtQueryObject");
        if(!nqo2)nqo2=(NQO2T)(ULONG_PTR)-1;
    }
    if(nqo2==(NQO2T)(ULONG_PTR)-1)return;
    {
        HANDLE ev=CreateEventW(0,1,0,0);
        if(ev){
            DWORD hf=0;
            BOOL ok=GetHandleInformation(ev,&hf);
            loghex3("control",(ULONGLONG)(ULONG_PTR)ev,ok?1:0,0);
            CloseHandle(ev);
        }
    }
    /* match specific keys: mojo-platform-channel-handle= and log-file= */
    static const char* keys[]={"channel-handle=","log-file="};
    for(int k=0;k<2;k++){
        const char*key=keys[k];
        int kl=0;while(key[kl])kl++;
        for(unsigned int i=0;i+kl+1<nch;i++){
            int m=1;
            for(int j=0;j<kl;j++){if(buf[i+j]!=(unsigned short)key[j]){m=0;break;}}
            if(!m)continue;
            unsigned int j=i+kl;
            unsigned long long v=0;int nd=0;
            while(j<nch&&buf[j]>='0'&&buf[j]<='9'&&nd<10){v=v*10+(buf[j]-'0');j++;nd++;}
            if(!nd)continue;
            DWORD hf=0;
            BOOL ok=GetHandleInformation((HANDLE)(ULONG_PTR)v,&hf);
            loghex3(key,v,ok?1:0,GetLastError());
        }
    }
    /* enumerate process-type handles: any handle to a process other than self
       would be the browser's process handle used for mojo handle pulls */
    {
        DWORD self=GetCurrentProcessId();
        int found=0;DWORD totalh=0;DWORD nqofail=0;
        char tys[160];int tn=0;
        for(unsigned long long hv=4;hv<=0x20000&&found<10;hv+=4){
            HANDLE hh2=(HANDLE)(ULONG_PTR)hv;
            DWORD fl=0;
            if(!GetHandleInformation(hh2,&fl))continue;
            totalh++;
            unsigned char qb[512];
            if(nqo2(hh2,2,qb,sizeof(qb),0)!=0){nqofail++;continue;}
            char tc=(char)qb[16];
            if(tn<150){tys[tn++]=tc;tys[tn++]=':';}
            if(qb[16]!='P'||qb[17]!=0)continue; /* type name 'Process' as utf16: 'P',0 */
            DWORD tp=GetProcessId(hh2);
            loghex3("prochand",hv,(ULONGLONG)tp,tp==self?0:1);
            found++;
        }
        if(tn){tys[tn]=0;logline("hndtypes",tys);}
        loghex3("phdone",(ULONGLONG)totalh,(ULONGLONG)found,(ULONGLONG)nqofail);
    }
    /* scan complete */
    /* dump full cmdline for child processes (they die fast; this is the only record) */
    {
        unsigned short len2=*(unsigned short*)(rupp+0x70);
        unsigned short* buf2=*(unsigned short**)(rupp+0x78);
        if(buf2&&len2){
            char cb[900];int cn=0;
            unsigned int total=len2/2;
            unsigned int st=(total>190)?(total-190):0;
            for(unsigned int k=st;k<total&&cn<880;k++){
                unsigned short ch=buf2[k];
                cb[cn++]=(char)(ch>=32&&ch<127?ch:'.');
            }
            cb[cn]=0;
            logline("cmdtail",cb);
            cb[cn]=0;
            logline("cmdtail",cb);
            /* validate the mojo channel handle in child processes */
            {
                const unsigned short key[]={45,45,109,111,106,111,45,112,108,97,116,102,111,114,109,45,99,104,97,110,110,101,108,45,104,97,110,100,108,101,61};
                int klen=31;
                for(unsigned int k2=0;k2+33<total;k2++){
                    int mm=1;
                    for(int q=0;q<klen;q++){if(buf2[k2+q]!=(unsigned short)key[q]){mm=0;break;}}
                    if(mm){
                        unsigned long hv=0;unsigned int p=k2+klen;
                        while(buf2[p]>='0'&&buf2[p]<='9'){hv=hv*10+(buf2[p]-'0');p++;}
                        DWORD fl=0;
                        BOOL ok=GetHandleInformation((HANDLE)(ULONG_PTR)hv,&fl);
                        char mb[80];int mn=0;
                        const char*pre2="mojohnd ";while(*pre2)mb[mn++]=*pre2++;
                        mb[mn++]=(char)(ok?'1':'0');
                        mb[mn++]=' ';
                        mb[mn++]=(char)('0'+(int)(hv/1000000000%10));
                        mb[mn++]=(char)('0'+(int)(hv/100000000%10));
                        mb[mn++]=(char)('0'+(int)(hv/10000000%10));
                        mb[mn++]=(char)('0'+(int)(hv/1000000%10));
                        mb[mn++]=(char)('0'+(int)(hv/100000%10));
                        mb[mn++]=(char)('0'+(int)(hv/10000%10));
                        mb[mn++]=(char)('0'+(int)(hv/1000%10));
                        mb[mn++]=(char)('0'+(int)(hv/100%10));
                        mb[mn++]=(char)('0'+(int)(hv/10%10));
                        mb[mn++]=(char)('0'+(int)(hv%10));
                        mb[mn++]=' ';
                        DWORD ge=GetLastError();
                        mb[mn++]=(char)('0'+(int)(ge/100%10));
                        mb[mn++]=(char)('0'+(int)(ge/10%10));
                        mb[mn++]=(char)('0'+(int)(ge%10));
                        mb[mn]=0;
                        logline("mojohnd",mb);
                        /* non-blocking type probe: 1=disk 2=char 3=pipe 4=remote */
                        {
                            DWORD ft=GetFileType((HANDLE)(ULONG_PTR)hv);
                            DWORD ge2=GetLastError();
                            loghex3("mojotype",ft,(ULONGLONG)ge2,(ULONGLONG)hv);
                            /* is any invitation data already pending on the pipe? */
                            {
                                DWORD avail=0xdeadbeef;
                                BOOL pk=PeekNamedPipe((HANDLE)(ULONG_PTR)hv,0,0,0,&avail,0);
                                DWORD ge3=GetLastError();
                                loghex3("mojopeek",(ULONGLONG)pk,(ULONGLONG)avail,(ULONGLONG)ge3);
                            }
                            /* pipe direction: flags bit0=SERVER_END bit2=TYPE_MESSAGE;
                               a child that can only read can never answer the invite */
                            {
                                DWORD pf=0,os=0,is=0,ist=0;
                                BOOL gi=GetNamedPipeInfo((HANDLE)(ULONG_PTR)hv,&pf,&os,&is,&ist);
                                DWORD ge4=GetLastError();
                                loghex3("mojopipe",(ULONGLONG)gi,(ULONGLONG)pf,(ULONGLONG)ge4);
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
}
BOOL __stdcall DllMain(HMODULE h,DWORD reason,void* res){
    (void)h;(void)res;
    if(reason==1){
        {
            char nb[600];int nn=0;
            DWORD pid=GetCurrentProcessId();
            const char*pre="pid=";while(*pre)nb[nn++]=*pre++;
            char d[16];int dn=0;DWORD x=pid;char tmp[16];int tn=0;
            if(!x)tmp[tn++]='0';
            while(x){tmp[tn++]=(char)('0'+(x%10));x/=10;}
            while(tn)nb[nn++]=tmp[--tn];
            nb[nn++]=' ';
            unsigned short ip[520];DWORD in=GetModuleFileNameW(NULL,(PWSTR)ip,520);
            for(DWORD i=0;i<in&&nn<560;i++){unsigned short ch=ip[i];nb[nn++]=(char)(ch<128?ch:'?');}
            nb[nn++]=' ';
            nb[nn++]='@';
            unsigned short sp[520];DWORD sn=GetModuleFileNameW(h,(PWSTR)sp,520);
            for(DWORD i=0;i<sn&&nn<580;i++){unsigned short ch=sp[i];nb[nn++]=(char)(ch<128?ch:'?');}
            nb[nn]=0;
            /* production: no routine logging */
        }
        if(image_is_chrome()){
            logline("dllmain","attach");
            probe_cmdline_handles();
            spoof_peb_version();
#ifndef TESTBASE
            apply_eat_fixes();
#endif
            AddVectoredExceptionHandler(1,(void*)veh_delaylog);
            {HMODULE nt2=GetModuleHandleW(L"ntdll.dll");
             if(nt2){
                GPA_t gp=g_orig_gpa;
                if(gp)pRtlCaptureStackBackTrace=(RCSBT_t)gp(nt2,"RtlCaptureStackBackTrace");
             }}
            /* patch the exe module immediately: its IAT is already resolved at
               DllMain time, so the very first command-line read sees our flags */
#ifndef TESTBASE
            if(!env_flag("W7NOINJ"))augment_peb_commandline();
#endif
            HANDLE t=CreateThread(NULL,0,(void*(__stdcall*)(void*))worker,NULL,0,NULL);
            if(t)CloseHandle(t);
        }
    }
    return TRUE;
}
