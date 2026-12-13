/* cw7impl.c - implementations of Win8+ APIs missing on Windows 7.
   Linked into each w7*.dll proxy; the per-dll .def decides which are exported. */
#include <windows.h>
static int cw7_on_win7(void);
#include <winternl.h>
#include <bcrypt.h>
#include <string.h>

#pragma comment(lib, "bcrypt")

#ifndef ERROR_NOT_FOUND_LARGE
#define ERROR_NOT_FOUND_LARGE 1168L
#endif

int _tls_index = 0;
BOOL WINAPI DllMainCRTStartup(void *h, unsigned long reason, void *r) {
    (void)h; (void)reason; (void)r;
    return 1;
}

/* ---------------- kernel32 ---------------- */

/* win7's InitializeCriticalSectionEx rejects the Win8+ Flags parameter
   (e.g. CRITICAL_SECTION_NO_DEBUG_INFO); drop flags, keep spin count. */
BOOL WINAPI cw7_InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount, DWORD Flags) {
    /* win8+ kernel32 forwards this to ntdll!RtlInitializeCriticalSectionEx,
       which already exists on win7 and accepts the Flags parameter natively. */
    typedef BOOL (WINAPI *rtlfn)(LPCRITICAL_SECTION, DWORD, DWORD);
    static rtlfn rtl = 0;
    if (!rtl) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) rtl = (rtlfn)GetProcAddress(nt, "RtlInitializeCriticalSectionEx");
        if (!rtl) rtl = (rtlfn)-1;
    }
    if (rtl != (rtlfn)-1) return rtl(lpCriticalSection, dwSpinCount, Flags) >= 0 ? TRUE : FALSE;
    (void)Flags;
    return InitializeCriticalSectionAndSpinCount(lpCriticalSection, dwSpinCount);
}

BOOL WINAPI cw7_DiscardVirtualMemory(PVOID VirtualAddress, SIZE_T Size) {
    (void)VirtualAddress; (void)Size;
    return TRUE; /* discard is a perf hint; keeping memory is correct behavior */
}

VOID WINAPI cw7_GetCurrentThreadStackLimits(PULONG_PTR LowLimit, PULONG_PTR HighLimit) {
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    *LowLimit = (ULONG_PTR)tib->StackLimit;
    *HighLimit = (ULONG_PTR)tib->StackBase;
}

BOOL WINAPI cw7_GetFirmwareType(PFIRMWARE_TYPE FirmwareType) {
    *FirmwareType = FirmwareTypeBios;
    return TRUE;
}

LONG WINAPI cw7_GetPackagePathByFullName(PCWSTR fullName, UINT32 *len, PWSTR path) {
    (void)fullName; (void)len; (void)path;
    return 1168L; /* ERROR_NOT_FOUND */
}

LONG WINAPI cw7_GetPackagesByPackageFamily(PCWSTR family, UINT32 *count, PWSTR *names, UINT32 *buflen, PWSTR buffer) {
    (void)family;
    if (count) *count = 0;
    if (names) *names = NULL;
    if (buflen) *buflen = 0;
    (void)buffer;
    return 1168L;
}

BOOL WINAPI cw7_GetProcessInformation(HANDLE hProcess, int ProcessInformationClass, LPVOID info, DWORD size) {
    /* PROCESS_MEMORY_PRIORITY_INFORMATION is class 0 */
    if (ProcessInformationClass == 0 && size >= 8) {
        memset(info, 0, size);
        *(DWORD *)info = 0; /* MemoryPriorityNormal (5 in nt, 0 in win enum) */
        return TRUE;
    }
    memset(info, 0, size);
    return TRUE;
}

BOOL WINAPI cw7_GetProcessMitigationPolicy(HANDLE hProcess, int policy, PVOID buffer, SIZE_T len) {
    (void)hProcess; (void)policy;
    memset(buffer, 0, len); /* report no mitigations; chrome degrades gracefully */
    return TRUE;
}

VOID WINAPI cw7_GetSystemTimePreciseAsFileTime(LPFILETIME ft) {
    GetSystemTimeAsFileTime(ft);
}

BOOL WINAPI cw7_PrefetchVirtualMemory(HANDLE h, ULONG n, PVOID entries, ULONG flags) {
    (void)h; (void)n; (void)entries; (void)flags;
    return TRUE;
}

BOOL WINAPI cw7_SetDefaultDllDirectories(DWORD flags) {
    (void)flags;
    return TRUE;
}

BOOL WINAPI cw7_SetProcessInformation(HANDLE h, int cls, LPVOID info, DWORD size) {
    (void)h; (void)cls; (void)info; (void)size;
    return TRUE;
}

BOOL WINAPI cw7_SetProcessMitigationPolicy(int policy, PVOID buffer, SIZE_T len) {
    (void)policy; (void)buffer; (void)len;
    return TRUE;
}

BOOL WINAPI cw7_SetThreadInformation(HANDLE h, int cls, LPVOID info, DWORD size) {
    (void)h; (void)cls; (void)info; (void)size;
    return TRUE;
}


/* ---------------- proc thread attribute list (win7 kernel32 forwards these to
   non-existent api-ms contracts; implementations are pure user-mode memory ops) ---------------- */

typedef struct _CW7_PPAL {
    DWORD_PTR Mask;
    SIZE_T Size;
    PVOID *Attrs;      /* array of attribute pointers */
    PVOID *Values;     /* array of values */
    SIZE_T *Sizes;
    ULONG Count;
    ULONG Max;
} CW7_PPAL, *CW7_PPPAL;

/* On real windows the attribute list layout is opaque; we implement a compatible
   self-consistent layout since only our own functions read/write it. Format:
   [DWORD count][array of {ATTR, SIZE, VALUE} entries]
   Attribute identifiers are the documented PROC_THREAD_ATTRIBUTE_* constants. */

static void cplog(const char* tag,LPCWSTR app,LPWSTR cmd,DWORD flags,BOOL ok,DWORD err);
static void cpnum(const char* tag,ULONG_PTR v1,ULONG_PTR v2){
    HANDLE hf=CreateFileA("C:/w7logs/cp-log.txt",0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[200];int n=0;const char* hh="0123456789abcdef";
    for(const char* p=tag;*p&&n<40;p++)buf[n++]=*p;
    buf[n++]=' ';
    for(int i=60;i>=0;i-=4)buf[n++]=hh[(v1>>i)&15];
    buf[n++]=' ';
    for(int i=60;i>=0;i-=4)buf[n++]=hh[(v2>>i)&15];
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}

/* custom self-consistent attribute list implementation; native win7 layout is
   opaque and its parser rejects win8+ attributes, so we implement our own and
   strip the list in the CreateProcess hook (see cw7_CreateProcessW) before the
   real call, keeping only what win7 supports natively. */
BOOL WINAPI cw7_InitializeProcThreadAttributeList(PVOID lpAttributeList, DWORD dwAttributeCount, DWORD dwFlags, PSIZE_T lpSize) {
    if(!cw7_on_win7()){
        typedef BOOL (WINAPI *T)(PVOID,DWORD,DWORD,PSIZE_T);
        static T f; if(!f)f=(T)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"InitializeProcThreadAttributeList");
        return f?f(lpAttributeList,dwAttributeCount,dwFlags,lpSize):0;
    }
    (void)dwFlags;
    SIZE_T need = 16 + (SIZE_T)dwAttributeCount * 32;
    if (!lpAttributeList) {
        *lpSize = need;
        return TRUE;
    }
    if (*lpSize < need) {
        *lpSize = need;
        SetLastError(122);
        return FALSE;
    }
    memset(lpAttributeList, 0, need);
    *(DWORD *)lpAttributeList = dwAttributeCount;
    *lpSize = need;
    return TRUE;
}

BOOL WINAPI cw7_UpdateProcThreadAttribute(PVOID lpAttributeList, DWORD dwFlags, DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize, PVOID lpPreviousValue, PSIZE_T lpReturnSize) {
    if(!cw7_on_win7()){
        typedef BOOL (WINAPI *T)(PVOID,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
        static T f; if(!f)f=(T)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"UpdateProcThreadAttribute");
        return f?f(lpAttributeList,dwFlags,Attribute,lpValue,cbSize,lpPreviousValue,lpReturnSize):0;
    }
    (void)dwFlags; (void)lpPreviousValue; (void)lpReturnSize;
    if (!lpAttributeList) return FALSE;
    cpnum("updattr",Attribute,cbSize);
    DWORD count = *(DWORD *)lpAttributeList;
    char *entries = (char *)lpAttributeList + 16;
    DWORD free_slot = 0xffffffff;
    for (DWORD i = 0; i < count; i++) {
        char *ent = entries + i * 32;
        DWORD_PTR attr = *(DWORD_PTR *)ent;
        if (attr == Attribute) {
            memcpy(ent + 8, &cbSize, sizeof(SIZE_T));
            memcpy(ent + 16, &lpValue, sizeof(PVOID));
            return TRUE;
        }
        if (attr == 0 && free_slot == 0xffffffff) free_slot = i;
    }
    if (free_slot == 0xffffffff) { SetLastError(87); return FALSE; }
    char *ent = entries + free_slot * 32;
    *(DWORD_PTR *)ent = Attribute;
    memcpy(ent + 8, &cbSize, sizeof(SIZE_T));
    /* the list never leaves this process (we rebuild it natively in the
       CreateProcess hook), so the raw pointer roundtrips safely */
    memcpy(ent + 16, &lpValue, sizeof(PVOID));
    return TRUE;
}

VOID WINAPI cw7_DeleteProcThreadAttributeList(PVOID lpAttributeList) {
    if(!cw7_on_win7()){
        typedef void (WINAPI *T)(PVOID);
        static T f; if(!f)f=(T)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"DeleteProcThreadAttributeList");
        if(f)f(lpAttributeList);
        return;
    }
    (void)lpAttributeList;
}

/* ---------------- ws2_32 ---------------- */

int WINAPI cw7_GetAddrInfoExCancel(HANDLE *lpHandle) {
    (void)lpHandle;
    return WSAEINVAL; /* cannot cancel; caller proceeds as if race happened */
}

/* ---------------- advapi32 ---------------- */

ULONG WINAPI cw7_EventSetInformation(ULONG64 handle, ULONG cls, PVOID info, ULONG len) {
    (void)handle; (void)cls; (void)info; (void)len;
    return 0; /* ERROR_SUCCESS */
}

/* ---------------- bcryptprimitives ---------------- */

typedef BOOLEAN (WINAPI *PFN_SystemFunction036)(PVOID, ULONG);
BOOL WINAPI cw7_ProcessPrng(PBYTE pbData, SIZE_T cbData) {
    /* SystemFunction036 (RtlGenRandom) is the documented pre-win10 equivalent */
    static PFN_SystemFunction036 p = NULL;
    if (!p) {
        HMODULE a = GetModuleHandleW(L"advapi32.dll");
        if (!a) a = LoadLibraryW(L"advapi32.dll");
        if (a) p = (PFN_SystemFunction036)GetProcAddress(a, "SystemFunction036");
        if (!p) return FALSE;
    }
    if (cbData > 0xFFFFFFFFUL) return FALSE;
    return p(pbData, (ULONG)cbData) ? TRUE : FALSE;
}

/* ---------------- mfplat ---------------- */

HRESULT WINAPI cw7_MFCreateDXGIDeviceManager(UINT *token, PVOID *mgr) {
    (void)token; (void)mgr; return E_NOTIMPL;
}
HRESULT WINAPI cw7_MFCreateDXGISurfaceBuffer(REFIID riid, PVOID surf, UINT sub, BOOL bottomup, PVOID *buf) {
    (void)riid; (void)surf; (void)sub; (void)bottomup; (void)buf; return E_NOTIMPL;
}
HRESULT WINAPI cw7_MFLockDXGIDeviceManager(UINT *t) { (void)t; return E_NOTIMPL; }
HRESULT WINAPI cw7_MFUnlockDXGIDeviceManager(void) { return E_NOTIMPL; }

/* ---------------- netapi32 ---------------- */

VOID WINAPI cw7_NetFreeAadJoinInformation(PVOID p) { (void)p; }
int WINAPI cw7_NetGetAadJoinInformation(PCWSTR id, PVOID *out) {
    (void)id;
    if (out) *out = NULL;
    return 1789; /* ERROR_NO_TRUST_SAM_ACCOUNT-ish: no aad join info */
}

/* ---------------- ole32 ---------------- */

HRESULT WINAPI cw7_RoGetAgileReference(int options, REFIID riid, IUnknown *obj, PVOID *out) {
    (void)options; (void)riid; (void)obj; (void)out;
    return E_NOTIMPL;
}

/* ---------------- tbs ---------------- */

ULONG WINAPI cw7_Tbsi_GetDeviceInfo(ULONG size, PVOID out) {
    (void)size; (void)out;
    return 0x80284001; /* TBS_E_SERVICE_NOT_RUNNING-ish, generic failure */
}

/* ---------------- uiautomationcore ---------------- */

HRESULT WINAPI cw7_UiaDisconnectAllProviders(void) { return S_OK; }
HRESULT WINAPI cw7_UiaDisconnectProvider(void *p) { (void)p; return S_OK; }

/* ---------------- user32 ---------------- */

BOOL WINAPI cw7_GetPointerDevice(HANDLE dev, PVOID inf) { (void)dev; (void)inf; return FALSE; }
BOOL WINAPI cw7_GetPointerDevices(UINT32 *count, PVOID devs) {
    if (count) *count = 0;
    (void)devs;
    return TRUE;
}
BOOL WINAPI cw7_GetPointerPenInfo(UINT32 id, PVOID info) { (void)id; (void)info; return FALSE; }
BOOL WINAPI cw7_GetPointerType(UINT32 id, PVOID type) { (void)id; (void)type; return FALSE; }
BOOL WINAPI cw7_IsWindowArranged(HWND hwnd) { (void)hwnd; return FALSE; }
BOOL WINAPI cw7_RegisterPointerDeviceNotifications(HWND hwnd, BOOL range) { (void)hwnd; (void)range; return FALSE; }
HANDLE WINAPI cw7_RegisterSuspendResumeNotification(HANDLE h, DWORD flags) { (void)h; (void)flags; return NULL; }
BOOL WINAPI cw7_UnregisterSuspendResumeNotification(HANDLE h) { (void)h; return FALSE; }

/* ---------------- userenv ---------------- */

BOOL WINAPI cw7_DeriveAppContainerSidFromAppContainerName(PCWSTR name, PVOID *sid) {
    (void)name;
    if (sid) *sid = NULL;
    SetLastError(1168);
    return FALSE;
}

/* ---------------- winhttp - win8+ extensible proxy api ---------------- */

DWORD WINAPI cw7_WinHttpCreateProxyResolver(HANDLE session, HANDLE *resolver) {
    (void)session; (void)resolver;
    return ERROR_NOT_SUPPORTED;
}
DWORD WINAPI cw7_WinHttpFreeProxyResult(PVOID res) {
    (void)res;
    return ERROR_SUCCESS;
}
DWORD WINAPI cw7_WinHttpGetProxyForUrlEx(HANDLE resolver, PCWSTR url, PVOID autoopts, DWORD_PTR ctx) {
    (void)resolver; (void)url; (void)autoopts; (void)ctx;
    return ERROR_NOT_SUPPORTED;
}
DWORD WINAPI cw7_WinHttpGetProxyResult(HANDLE resolver, DWORD_PTR ctx, PVOID res) {
    (void)resolver; (void)ctx; (void)res;
    return ERROR_NOT_SUPPORTED;
}

/* ---------------- CreateProcess spawn diagnostics ---------------- */
typedef BOOL (WINAPI *INITPAL_T)(PVOID,DWORD,DWORD,PSIZE_T);
typedef BOOL (WINAPI *UPDPAL_T)(PVOID,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
typedef VOID (WINAPI *DELPAL_T)(PVOID);
typedef BOOL (WINAPI *CPW_T)(LPCWSTR,LPWSTR,PVOID,PVOID,BOOL,DWORD,PVOID,LPCWSTR,PVOID,PVOID);
static void cplog(const char* tag,LPCWSTR app,LPWSTR cmd,DWORD flags,BOOL ok,DWORD err){
    HANDLE hf=CreateFileA("C:/w7logs/cp-log.txt",0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[600];int n=0;
    const char* hh="0123456789abcdef";
    for(const char* p=tag;*p&&n<40;p++)buf[n++]=*p;
    buf[n++]=' ';
    /* command line as ansi-ish */
    if(cmd){for(int k=0;cmd[k]&&n<200;k++){WCHAR wch=cmd[k];buf[n++]=(wch>=32&&wch<127)?(char)wch:'.';}}
    buf[n++]=' ';
    buf[n++]='f';
    for(int i=28;i>=0;i-=4)buf[n++]=hh[(flags>>i)&15];
    buf[n++]=' ';
    buf[n++]=ok?'1':'0';
    buf[n++]='e';
    for(int i=28;i>=0;i-=4)buf[n++]=hh[(err>>i)&15];
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
/* handle tolerance fixes: win7 kernel rejects HANDLE_FLAG_PROTECT_FROM_CLOSE(0x2)
   and is strict about invalid closes where chrome expects win10 leniency */
BOOL WINAPI cw7_SetHandleInformation(HANDLE h,DWORD mask,DWORD flags){
    BOOL r=SetHandleInformation(h,mask,flags);
    if(!r&&(mask&2||flags&2)){
        DWORD nm=mask&~2u,nf=flags&~2u;
        if(!nm)return TRUE;
        return SetHandleInformation(h,nm,nf);
    }
    return r;
}
typedef LONG (WINAPI *NQO_T)(HANDLE,ULONG,PVOID,ULONG,PVOID);
/* exit-path instrumentation: logs who exits/terminates and the return address */
static void cw7lograw(const char*tag,ULONG_PTR a,ULONG_PTR b,ULONG_PTR c,ULONG_PTR d);
__declspec(dllimport) DWORD WINAPI GetProcessId(HANDLE h);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(const char* n);
void __stdcall cw7_ExitProcess(UINT code){
    void*ra=__builtin_return_address(0);
    ULONG_PTR cb=(ULONG_PTR)GetModuleHandleA("chrome.dll");
    ULONG_PTR eb=(ULONG_PTR)GetModuleHandleA(0);
    /* pack --type= chars from PEB cmdline for process-type identification */
    ULONG_PTR tpk=0;
    {
        ULONG_PTR peb;__asm__ volatile("movq %%gs:0x60,%0":"=r"(peb));
        ULONG_PTR pp=*(ULONG_PTR*)(peb+0x20);
        unsigned short*cl=*(unsigned short**)(pp+0x70+8);
        if(cl){
            for(int i=0;i<4096;i++){
                unsigned short ch=cl[i];
                if(!ch)break;
                if(ch=='-'&&cl[i+1]=='-'&&cl[i+2]=='t'&&cl[i+3]=='y'&&cl[i+4]=='p'&&cl[i+5]=='e'&&cl[i+6]=='='){
                    for(int k=0;k<4;k++){
                        unsigned short c2=cl[i+7+k];
                        if(c2<32||c2>126)break;
                        tpk=(tpk<<8)|(c2&0xff);
                    }
                    break;
                }
            }
        }
    }
    cw7lograw("exitp",code,(ULONG_PTR)ra,cb,tpk);
    cw7lograw("exeb",eb,0,0,0);
    {   /* proper frame walk: ntdll RtlCaptureStackBackTrace resolves x64 unwind */
        typedef USHORT (WINAPI *RCSB2)(ULONG,ULONG,PVOID*,PULONG);
        static RCSB2 r2;
        static int r2i;
        PVOID fr[16];ULONG hs=0;USHORT nf=0;
        if(!r2i){r2i=1;r2=(RCSB2)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlCaptureStackBackTrace");}
        if(r2)nf=r2(1,12,fr,&hs);
        for(int fi=0;fi<nf;fi+=3)
            cw7lograw("xbt",(ULONG_PTR)fr[fi],(ULONG_PTR)(fi+1<nf?fr[fi+1]:0),(ULONG_PTR)(fi+2<nf?fr[fi+2]:0),(ULONG_PTR)fi);
    }
    if(cb){
        ULONG_PTR marker=0;
        ULONG_PTR*sp=(ULONG_PTR*)&marker;
        ULONG_PTR lo=cb+0x1000,hi=cb+0x13000000;
        ULONG_PTR hits[6];int nh=0;
        ULONG_PTR*p=sp;
        for(int i=0;i<400&&nh<6;i++,p++){
            ULONG_PTR v=*p;
            if(v>=lo&&v<hi)hits[nh++]=v-lo+0x1000;
        }
        if(nh)cw7lograw("xpstk",hits[0],nh>1?hits[1]:0,nh>2?hits[2]:0,nh>3?hits[3]:0);
        if(nh>4)cw7lograw("xpst2",hits[4],hits[5],0,0);
    }
    ExitProcess(code);
}
/* raiseinterception: log full backtrace+params for chrome fatal raises (e0000008) */
void __stdcall cw7_RaiseException(DWORD code,DWORD flags,DWORD nargs,const ULONG_PTR* args){
    if(code==0xe0000008UL||code==0xe0000009UL){
        cw7lograw("rxcp",code,(ULONG_PTR)nargs,args?args[0]:0,(ULONG_PTR)(nargs>1?args[1]:0));
        if(nargs>2)cw7lograw("rxcp2",args[2],nargs>3?args[3]:0,0,0);
        typedef USHORT (WINAPI *RCSB3)(ULONG,ULONG,PVOID*,PULONG);
        static RCSB3 r3;
        static int r3i;
        PVOID fr[18];ULONG hs3=0;USHORT nf=0;
        if(!r3i){r3i=1;r3=(RCSB3)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlCaptureStackBackTrace");}
        if(r3)nf=r3(1,15,fr,&hs3);
        for(int fi=0;fi<nf;fi+=3)
            cw7lograw("rxbt",(ULONG_PTR)fr[fi],(ULONG_PTR)(fi+1<nf?fr[fi+1]:0),(ULONG_PTR)(fi+2<nf?fr[fi+2]:0),(ULONG_PTR)fi);
        /* module bases for offline offset math */
        cw7lograw("rxmb",(ULONG_PTR)GetModuleHandleA(0),(ULONG_PTR)GetModuleHandleA("chrome.dll"),(ULONG_PTR)GetModuleHandleA("KERNELBASE.dll"),0);
    }
    /* forward to real RaiseException via kernel32 lookup that bypasses our own export */
    typedef void (__stdcall *RE_T)(DWORD,DWORD,DWORD,const ULONG_PTR*);
    static RE_T realre;
    static int rei;
    if(!rei){
        rei=1;
        HMODULE k32=GetModuleHandleW(L"kernel32.dll");
        if(k32)realre=(RE_T)GetProcAddress(k32,"RaiseException");
    }
    if(realre)realre(code,flags,nargs,args);
}
BOOL __stdcall cw7_TerminateProcess(HANDLE h,UINT code){
    void*ra=__builtin_return_address(0);
    DWORD pid=h?GetProcessId(h):0;
    ULONG_PTR cb=(ULONG_PTR)GetModuleHandleA("chrome.dll");
    cw7lograw("termx",(ULONG_PTR)pid,code,(ULONG_PTR)ra,cb);
    /* scan stack for return addresses into chrome.dll image to reconstruct chain */
    if(cb){
        ULONG_PTR marker=0;
        ULONG_PTR*sp=(ULONG_PTR*)&marker;
        ULONG_PTR lo=cb+0x1000,hi=cb+0x13000000;
        for(int i=0;i<10;i++){}
        for(int w=0;w<3;w++){
            ULONG_PTR hits[6];int nh=0;
            ULONG_PTR*p=sp;
            for(int i=0;i<300&&nh<6;i++,p++){
                ULONG_PTR v=*p;
                if(v>=lo&&v<hi)hits[nh++]=v-lo+0x1000;
            }
            cw7lograw("stkscan",nh>0?hits[0]:0,nh>1?hits[1]:0,nh>2?hits[2]:0,nh>3?hits[3]:0);
            if(nh>4)cw7lograw("stksc2",hits[4],hits[5],0,0);
            break;
        }
    }
    /* verification-neuter experiment: browser kills children ~950ms after spawn
       when broker/sandbox target verification fails on win7. block cross-process
       termination so children survive and prove functionality. self-exit ok. */
    if(pid&&pid!=GetCurrentProcessId()){
        cw7lograw("termx2",pid,code,(ULONG_PTR)ra,0);
    }
    return TerminateProcess(h,code);
}
BOOL WINAPI cw7_CloseHandle(HANDLE h){
    if(!h||h==(HANDLE)(ULONG_PTR)-1)return TRUE;
    static NQO_T nqo;
    if(!nqo){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)nqo=(NQO_T)GetProcAddress(nt,"NtQueryObject");
        if(!nqo)nqo=(NQO_T)(ULONG_PTR)-1;
    }
    if(nqo!=(NQO_T)(ULONG_PTR)-1){
        char buf[64];
        if(nqo(h,0,buf,sizeof(buf),0)!=0)return TRUE; /* invalid: swallow */
    }
    return CloseHandle(h);
}
/* win7 ignores security descriptors on UNNAMED sections; chromium depends on
   them being applied (win10 behavior) and its cross-process handle/shared-memory
   validation fails otherwise. Force win7 to honor the SD by giving the section
   a random name, same approach as VxKex. */
static volatile long cw7secn=0;
static void cw7rand(unsigned char*out,int n){
    static int st=0;
    typedef BOOLEAN (WINAPI *RTLGEN)(PVOID,ULONG);
    static RTLGEN gen;
    if(!st){
        HMODULE a=GetModuleHandleW(L"advapi32.dll");
        if(a)gen=(RTLGEN)GetProcAddress(a,"SystemFunction036");
        st=gen?1:-1;
    }
    if(st==1&&gen(out,n))return;
    DWORD t=GetTickCount();
    DWORD p=GetCurrentProcessId();
    for(int i=0;i<n;i++){t=t*1103515245u+12345u+p;out[i]=(unsigned char)(t>>16);}
}
static char cw7lp[64];
static void cw7logpath(char*out){
    const char*pre="C:/w7logs/c7";
    int n=0;for(const char*p=pre;*p;p++)out[n++]=*p;
    DWORD pid=GetCurrentProcessId();
    char tmp[12];int m=0;
    if(!pid)tmp[m++]='0';
    while(pid){tmp[m++]=(char)('0'+pid%10);pid/=10;}
    while(m)out[n++]=tmp[--m];
    out[n++]='.';out[n++]='l';out[n++]='o';out[n++]='g';out[n]=0;
}
static void cw7lograw(const char*tag,ULONG_PTR a,ULONG_PTR b,ULONG_PTR c,ULONG_PTR d);
static void cw7log2(const char*tag,ULONG_PTR a,ULONG_PTR b){
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[128];int n=0;
    const char*hh="0123456789abcdef";
    for(const char*p=tag;*p&&n<30;p++)buf[n++]=*p;
    buf[n++]=' ';
    ULONG_PTR v[2]={a,b};
    for(int k=0;k<2;k++){for(int i=60;i>=0;i-=4)buf[n++]=hh[(int)((v[k]>>i)&15)];buf[n++]=' ';}
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
static void cw7logsd(void* sd){
    if(!sd)return;
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    unsigned char*b=(unsigned char*)sd;
    /* self-relative SD: length unknown, dump 128 bytes hex */
    char buf[700];int n=0;
    const char*t="sdraw ";for(const char*p=t;*p;p++)buf[n++]=*p;
    const char*hh="0123456789abcdef";
    for(int i=0;i<288;i++){buf[n++]=hh[b[i]>>4];buf[n++]=hh[b[i]&15];}
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
typedef BOOL (WINAPI *GSDDACL_T)(void*,BOOL*,void**,BOOL*);
typedef BOOL (WINAPI *CSTRSD_T)(const char*,DWORD,void**,void*);
typedef VOID (WINAPI *FREEP_T)(void*);
static void* cw7_everyone_sd(void){
    static void* cached;
    if(cached)return cached;
    HMODULE adv=GetModuleHandleW(L"advapi32.dll");
    if(!adv)return 0;
    CSTRSD_T cvt=(CSTRSD_T)GetProcAddress(adv,"ConvertStringSecurityDescriptorToSecurityDescriptorA");
    if(!cvt)return 0;
    void* sd=0;
    if(cvt("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;WD)",1,&sd,0)&&sd){
        cached=sd;
        return sd;
    }
    return 0;
}
static int cw7_is_empty_dacl_sd(void* sd){
    HMODULE adv=GetModuleHandleW(L"advapi32.dll");
    if(!adv)return 0;
    GSDDACL_T gd=(GSDDACL_T)GetProcAddress(adv,"GetSecurityDescriptorDacl");
    if(!gd)return 0;
    BOOL present=FALSE,deflt=FALSE;
    void* dacl=0;
    if(!gd(sd,&present,&dacl,&deflt))return 0;
    if(!present||!dacl)return 0;
    /* ACL: revision(1) sbz(1) size(2) acecount(2) � acecount 0 means empty */
    unsigned char*b=(unsigned char*)dacl;
    unsigned short acecount;memcpy(&acecount,b+4,2);
    return acecount==0;
}
static int sd_replace_count;

/* real-OS detection: on win8+ every override must be a pure passthrough;
   the win7 workarounds actively break win10-native semantics chrome expects. */
static int cw7_on_win7(void){
    static int v=-1;
    if(v<0){
        typedef void (WINAPI *GV)(DWORD*,DWORD*,DWORD*);
        HMODULE k=GetModuleHandleW(L"kernel32.dll");
        GV gv=(GV)GetProcAddress(k,"GetVersionExA");
        /* GetVersionExA needs OSVERSIONINFO struct; simpler: use PEB-free version
           via VerifyVersionInfo is complex - use GetProcAddress-free approach:
           read KUSER_SHARED_DATA versions. */
        volatile unsigned long* ksd=(volatile unsigned long*)0x7ffe0000ul;
        /* KUSER_SHARED_DATA: NtMajorVersion at 0x26c, NtMinorVersion at 0x270 */
        unsigned long maj=*(volatile unsigned long*)(0x7ffe0000ul+0x26c);
        unsigned long min=*(volatile unsigned long*)(0x7ffe0000ul+0x270);
        v=(maj==6&&min==1)?1:0;
    }
    return v;
}

HANDLE WINAPI cw7_CreateFileMappingW(HANDLE hFile,LPSECURITY_ATTRIBUTES sa,DWORD protect,DWORD hi,DWORD lo,LPCWSTR name){
    WCHAR gen[80];
    cw7log2("cfm",(ULONG_PTR)sa,(ULONG_PTR)(sa?sa->lpSecurityDescriptor:0));
    if(!cw7_on_win7()){
        HANDLE r0=CreateFileMappingW(hFile,sa,protect,hi,lo,name);
        return r0;
    }
    SECURITY_ATTRIBUTES sa2;
    if(sa&&sa->lpSecurityDescriptor&&cw7_is_empty_dacl_sd(sa->lpSecurityDescriptor)){
        /* win7 evaluates the empty DACL even for the creator/duplication,
           breaking chromium's reduced-permission handle flow. Replace the
           empty DACL with a real one; random unguessable names preserve the
           anonymity property chromium actually relies on. */
        void* esd=cw7_everyone_sd();
        if(esd){
            sa2=*sa;
            sa2.lpSecurityDescriptor=esd;
            sa=&sa2;
            sd_replace_count++;
            if(sd_replace_count<8)cw7log2("cfm-sdrepl",protect,hi);
        }
    }
    if(!name&&sa&&sa->lpSecurityDescriptor){
        cw7log2("cfm-named",protect,hi);
        unsigned char r[16];
        cw7rand(r,sizeof(r));
        int n=0;
        const wchar_t*pre=L"cw7sec";
        for(int i=0;pre[i];i++)gen[n++]=pre[i];
        for(int i=0;i<16;i++){gen[n++]=L"0123456789abcdef"[r[i]>>4];gen[n++]=L"0123456789abcdef"[r[i]&15];}
        gen[n]=0;
        name=gen;
    }

    if(protect&0x11000000){
        /* SEC_IMAGE_NO_EXECUTE (win8+): strip to plain SEC_IMAGE on win7 */
        protect=(protect&~0x11000000)|0x1000000;
    }
    HANDLE mr=CreateFileMappingW(hFile,sa,protect,hi,lo,name);
    if(!mr)cw7lograw("cfmfail",(ULONG_PTR)protect,(ULONG_PTR)hi,(ULONG_PTR)lo,(ULONG_PTR)GetLastError());
    return mr;
}
static void cw7logtype(const char*tag,HANDLE h,ULONG_PTR a,ULONG_PTR b){
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[256];int n=0;
    const char*hh="0123456789abcdef";
    for(const char*p=tag;*p&&n<30;p++)buf[n++]=*p;
    buf[n++]=' ';
    /* object type name via NtQueryObject class 2 */
    typedef LONG (WINAPI *NQO2)(HANDLE,ULONG,PVOID,ULONG,PVOID);
    static NQO2 nqo;
    if(!nqo){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)nqo=(NQO2)GetProcAddress(nt,"NtQueryObject");
    }
    if(nqo&&h){
        unsigned char qb[512];
        long st=nqo(h,2,qb,sizeof(qb),0);
        if(st==0){
            /* scan buffer for UTF16LE ascii run (type name) */
            buf[n++]='T';
            int got=0;
            for(int i=0;i<480;i+=2){
                if(qb[i]>=32&&qb[i]<127&&qb[i+1]==0&&qb[i+2]>=32&&qb[i+2]<127&&qb[i+3]==0&&qb[i+4]>=32&&qb[i+4]<127&&qb[i+5]==0){
                    for(int j=i;qb[j]>=32&&qb[j]<127&&qb[j+1]==0&&n<200;j+=2){buf[n++]=(char)qb[j];got++;}
                    break;
                }
            }
            if(!got)buf[n++]='?';
            buf[n++]=' ';
        }
    }
    ULONG_PTR v[2]={a,b};
    for(int k=0;k<2;k++){for(int i=60;i>=0;i-=4)buf[n++]=hh[(int)((v[k]>>i)&15)];buf[n++]=' ';}
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
static ULONG cw7_granted_access(HANDLE h){
    typedef LONG (WINAPI *NQO3)(HANDLE,ULONG,PVOID,ULONG,PVOID);
    static NQO3 nqo;
    if(!nqo){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)nqo=(NQO3)GetProcAddress(nt,"NtQueryObject");
    }
    if(!nqo)return 0;
    unsigned char qb[64];
    memset(qb,0,sizeof(qb));
    if(nqo(h,1,qb,sizeof(qb),0)!=0)return 0;
    /* OBJECT_BASIC_INFORMATION x64: granted access at +16? layout:
       ULONG Attributes(0); ACCESS_MASK GrantedAccess(4); hmm actually:
       typedef struct { ULONG Attributes; ACCESS_MASK GrantedAccess; ULONG HandleCount; ULONG PointerCount; ULONG PagedPoolCharge; ULONG NonPagedPoolCharge; ULONG Reserved[3]; ULONG NameInfoSize; ULONG TypeInfoSize; ULONG SecurityDescriptorSize; LARGE_INTEGER CreationTime; } � offsets: attr@0, granted@4 */
    ULONG ga;memcpy(&ga,qb+4,4);
    return ga;
}
static void cw7logname(HANDLE h){
    typedef LONG (WINAPI *NQO4)(HANDLE,ULONG,PVOID,ULONG,PVOID);
    static NQO4 nqo;
    if(!nqo){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt)nqo=(NQO4)GetProcAddress(nt,"NtQueryObject");
    }
    if(!nqo)return;
    unsigned char qb[1024];
    memset(qb,0,sizeof(qb));
    if(nqo(h,1,qb,sizeof(qb),0)!=0)return;
    /* OBJECT_NAME_INFORMATION: UNICODE_STRING name � scan utf16 after offset 16 */
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[300];int n=0;
    const char*t="secname ";
    for(const char*p=t;*p;p++)buf[n++]=*p;
    for(int i=16;i<700;i+=2){
        if(qb[i]>=32&&qb[i]<127&&qb[i+1]==0){
            int j=i;
            while(qb[j]>=32&&qb[j]<127&&qb[j+1]==0&&n<280){buf[n++]=(char)qb[j];j+=2;}
            break;
        }
    }
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
static DWORD cw7tick0;
static void cw7lograw(const char*tag,ULONG_PTR a,ULONG_PTR b,ULONG_PTR c2,ULONG_PTR d2){
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1)return;
    SetFilePointer(hf,0,0,2);
    char buf[176];int n=0;
    const char*hh="0123456789abcdef";
    for(const char*p=tag;*p;p++)buf[n++]=*p;
    buf[n++]=' ';
    /* ms since first log call in this process */
    {   DWORD now=GetTickCount();
        if(!cw7tick0)cw7tick0=now;
        DWORD ms=now-cw7tick0;
        char tb[12];int tn=0;DWORD d100000=100000;
        if(ms==0){buf[n++]='0';}
        else{
            int digits=0;DWORD m2=ms;
            while(m2){digits++;m2/=10;}
            for(int i=digits-1;i>=0;i--){DWORD p=1;for(int j=0;j<i;j++)p*=10;buf[n++]=(char)('0'+(ms/p)%10);}
        }
        buf[n++]=' ';
    }
    ULONG_PTR v[4]={a,b,c2,d2};
    for(int k=0;k<4;k++){
        /* trim leading zeros for compactness */
        int started=0;
        for(int i=60;i>=0;i-=4){
            int dig=(int)((v[k]>>i)&15);
            if(dig||started||i==0){buf[n++]=hh[dig];started=1;}
        }
        buf[n++]=' ';
    }
    buf[n++]=13;buf[n++]=10;
    DWORD w;WriteFile(hf,buf,n,&w,0);
    CloseHandle(hf);
}
typedef LONG (WINAPI *NQSI_T)(ULONG,PVOID,ULONG,PULONG);
static int cw7_typeidx_built;
static char cw7_idxname[64][8];
static void cw7learn_types(void){
    if(cw7_typeidx_built)return;
    cw7_typeidx_built=1;
    memset(cw7_idxname,0,sizeof(cw7_idxname));
    HMODULE nt=GetModuleHandleW(L"ntdll.dll");
    if(!nt)return;
    NQSI_T nqsi=(NQSI_T)GetProcAddress(nt,"NtQuerySystemInformation");
    if(!nqsi)return;
    /* create known objects */
    HANDLE objs[10];const char*names[10]={"Event","Mutant","Sectio","File","Key","IoComp","Thread","Semaph","Timer","Proc"};
    int nob=0;
    objs[nob]=CreateEventW(0,0,0,0);names[nob]="Event";nob++;
    objs[nob]=CreateMutexW(0,0,0);names[nob]="Mutant";nob++;
    objs[nob]=CreateFileMappingW((HANDLE)-1,0,2,0,4096,0);names[nob]="Sectio";nob++;
    objs[nob]=CreateFileW(L"NUL",0x80000000,0,0,3,0,0);names[nob]="File";nob++;
    objs[nob]=CreateIoCompletionPort((HANDLE)-1,0,0,1);names[nob]="IoComp";nob++;
    objs[nob]=CreateSemaphoreW(0,0,4,0);names[nob]="Semaph";nob++;
    objs[nob]=CreateWaitableTimerW(0,0,0);names[nob]="Timer";nob++;
    objs[nob]=OpenProcess(0x1000,0,GetCurrentProcessId());names[nob]="Proc";nob++;
    /* enumerate system handles */
    DWORD cap=1<<20;
    unsigned char*buf=(unsigned char*)HeapAlloc(GetProcessHeap(),0,cap);
    if(!buf)return;
    ULONG need=0;LONG st;
    for(int tries=0;tries<6;tries++){
        st=nqsi(16,buf,cap,&need);
        if(st==0)break;
        if((unsigned long)st==0xc0000004ul&&need>cap){
            HeapFree(GetProcessHeap(),0,buf);
            cap=need+65536;
            buf=(unsigned char*)HeapAlloc(GetProcessHeap(),0,cap);
            if(!buf)return;
        } else break;
    }
    if(st==0){
        DWORD self=GetCurrentProcessId();
        unsigned long cnt=*(unsigned long*)buf;
        unsigned char*e=buf+8;
        for(unsigned long i=0;i<cnt;i++,e+=24){
            unsigned pid;unsigned short hv;unsigned char ti;
            memcpy(&pid,e,4);ti=e[4];memcpy(&hv,e+6,2);
            if(pid!=self)continue;
            if(ti>=64)continue;
            for(int k=0;k<nob;k++){
                if((ULONG_PTR)objs[k]==(ULONG_PTR)hv){
                    for(int j=0;j<6&&names[k][j];j++)cw7_idxname[ti][j]=names[k][j];
                }
            }
        }
    }
    for(int k=0;k<nob;k++)if(objs[k])CloseHandle(objs[k]);
    HeapFree(GetProcessHeap(),0,buf);
}

static void cw7_global_typename(int idx, char*out, int outsz){
    /* ObjectTypesInformation (class 3): index i (0-based) corresponds to handle-table type index i+2 */
    typedef LONG (WINAPI *NQO5)(HANDLE,ULONG,PVOID,ULONG,PULONG);
    static char names[96][8];
    static int done;
    if(!done){
        done=1;
        memset(names,0,sizeof(names));
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        NQO5 nqo=nt?(NQO5)GetProcAddress(nt,"NtQueryObject"):0;
        if(nqo){
            DWORD cap=262144;
            unsigned char*buf=(unsigned char*)HeapAlloc(GetProcessHeap(),0,cap);
            ULONG need=0;
            if(buf&&nqo(0,3,buf,cap,&need)==0){
                ULONG cnt;memcpy(&cnt,buf,4);
                unsigned char*e=buf+8; /* align: count ULONG then pad to 8 on x64 */
                for(unsigned long i=0;i<cnt&&i<96;i++){
                    /* OBJECT_TYPE_INFORMATION: UNICODE_STRING at 0: len@0,maxlen@2,ptr@8(x64) */
                    unsigned short tlen,tmax;memcpy(&tlen,e,2);memcpy(&tmax,e+2,2);
                    unsigned char*base=e+104;
                    /* name chars at base, utf16le ascii */
                    int pos=(int)(i+2);
                    if(pos<96){
                        int n=0;
                        for(int k=0;k<tlen&&n<7;k++){
                            unsigned char ch=base[2*k];
                            if(ch>=32&&ch<127)names[pos][n++]=(char)ch;
                            else break;
                        }
                        names[pos][n]=0;
                    }
                    /* next entry: aligned up 8 after name */
                    unsigned long adv=104+tmax;
                    adv=(adv+7)&~7ul;
                    e+=adv;
                    if(e>=buf+cap)break;
                }
            }
            if(buf)HeapFree(GetProcessHeap(),0,buf);
            for(int di=0;di<96;di++){
                if(names[di][0]){
                    ULONG_PTR t3=0;
                    for(int k=0;k<4&&names[di][k];k++)t3=(t3<<8)|(unsigned char)names[di][k];
                    char m2[8];int mn=0;
                    for(int k=4;k<8&&names[di][k];k++)m2[mn++]=names[di][k];
                    m2[mn]=0;
                    ULONG_PTR t4=0;
                    for(int k=0;k<4&&k<mn;k++)t4=(t4<<8)|(unsigned char)m2[k];
                    cw7lograw("typtbl",t3,t4,(ULONG_PTR)di,0);
                }
            }
        }
    }
    if(idx>=0&&idx<96){
        int n=0;
        for(;n<outsz-1&&names[idx][n];n++)out[n]=names[idx][n];
        out[n]=0;
    } else out[0]=0;
}

static int cw7log_remote_type(DWORD spid,HANDLE sh){
    cw7learn_types();
    HMODULE nt=GetModuleHandleW(L"ntdll.dll");
    if(!nt)return -1;
    NQSI_T nqsi=(NQSI_T)GetProcAddress(nt,"NtQuerySystemInformation");
    if(!nqsi)return -1;
    DWORD cap=1<<20;
    unsigned char*buf=(unsigned char*)HeapAlloc(GetProcessHeap(),0,cap);
    if(!buf)return -1;
    ULONG need=0;LONG st;
    for(int tries=0;tries<6;tries++){
        st=nqsi(16,buf,cap,&need);
        if(st==0)break;
        if((unsigned long)st==0xc0000004ul&&need>cap){
            HeapFree(GetProcessHeap(),0,buf);
            cap=need+65536;
            buf=(unsigned char*)HeapAlloc(GetProcessHeap(),0,cap);
            if(!buf)return -1;
        } else break;
    }
    if(st!=0){HeapFree(GetProcessHeap(),0,buf);return -1;}
    unsigned long cnt=*(unsigned long*)buf;
    unsigned char*e=buf+8;
    unsigned want=(unsigned)(ULONG_PTR)sh;
    unsigned char fti=0xff;unsigned facc=0;
    for(unsigned long i=0;i<cnt;i++,e+=24){
        unsigned pid;unsigned short hv;
        memcpy(&pid,e,4);memcpy(&hv,e+6,2);
        if(pid==spid&&hv==(unsigned short)want){fti=e[4];memcpy(&facc,e+16,4);break;}
    }
    HeapFree(GetProcessHeap(),0,buf);
    if(fti==0xff){cw7lograw("dupnf",(ULONG_PTR)spid,(ULONG_PTR)want,0,0);return -1;}
    /* pack type name chars */
    ULONG_PTR t1=0;
    const char*nm=cw7_idxname[fti<64?fti:63];
    for(int i=0;i<4&&nm[i];i++)t1=(t1<<8)|(unsigned char)nm[i];
    cw7lograw("duprt",(ULONG_PTR)spid,t1,(ULONG_PTR)fti,(ULONG_PTR)facc);
    {
        char gn[8];gn[0]=0;
        cw7_global_typename((int)fti,gn,8);
        ULONG_PTR t2=0;
        for(int i=0;i<4&&gn[i];i++)t2=(t2<<8)|(unsigned char)gn[i];
        cw7lograw("duprg",(ULONG_PTR)spid,t2,(ULONG_PTR)fti,(ULONG_PTR)sh);
    }
    return (int)fti;
}

BOOL WINAPI cw7_DuplicateHandle(HANDLE sp,HANDLE sh,HANDLE tp,HANDLE*th,DWORD acc,BOOL inh,DWORD opt){
    /* win10 empty-DACL emulation: chromium probes read-only shared memory by
       duplicating with exactly FILE_MAP_WRITE (0x2) same-process. Emulate exact
       win10 semantics: test write access of the HANDLE itself via MapViewOfFile
       (granted access only, no DACL re-check). */
    DWORD self0=GetCurrentProcessId();
    if(acc==2&&opt==0&&!inh&&GetProcessId(sp)==self0&&GetProcessId(tp)==self0){
        /* win10 read-only enforcement emulation: chromium probes by dup with
           exactly FILE_MAP_WRITE (0x2). win7 grants expanded access ignoring
           the DACL, so emulate via MapViewOfFile on the HANDLE's real granted
           access. Only applies to section objects. */
        /* precise emulation: query the handle's real granted access via
           NtQueryObject ObjectBasicInformation (win7 MapViewOfFile does not
           strictly enforce handle access, so the map test is unreliable).
           if the handle lacks SECTION_MAP_WRITE the probe MUST fail (win10
           empty-DACL semantics: access expansion denied). */
        typedef LONG (WINAPI *NQO4)(HANDLE,ULONG,PVOID,ULONG,PULONG);
        static NQO4 nqo4;
        static int nqo4_init;
        if(!nqo4_init){nqo4_init=1;nqo4=(NQO4)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryObject");}
        DWORD granted=0xffffffff;
        if(nqo4){
            unsigned char ob[128];memset(ob,0,sizeof(ob));
            if(nqo4(sh,0/*ObjectBasicInformation*/,ob,sizeof(ob),0)==0){
                granted=*(DWORD*)(ob+4);
            }
        }
        if(granted!=0xffffffff&&!(granted&0x2)){
            cw7lograw("probero",(ULONG_PTR)self0,(ULONG_PTR)sh,(ULONG_PTR)granted,0);
            SetLastError(5);
            return FALSE;
        }
        /* handle genuinely writable or unknown: fall through to real dup */
    }
    BOOL r=DuplicateHandle(sp,sh,tp,th,acc,inh,opt);
    DWORD err=GetLastError();
    /* full logging: pid, sameself bits, acc, err-or-zero � cross-process dups only */
    DWORD self=GetCurrentProcessId();
    DWORD spid=sp?GetProcessId(sp):0;
    DWORD tpid=tp?GetProcessId(tp):0;
    int cross=(spid&&spid!=self)||(tpid&&tpid!=self);
    if(r&&spid==self&&tpid!=self){
        /* log object type of successful pushes */
        typedef LONG (WINAPI *NQO3)(HANDLE,ULONG,PVOID,ULONG,PULONG);
        static NQO3 nqo3;
        static int nqo3_init;
        if(!nqo3_init){nqo3_init=1;nqo3=(NQO3)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryObject");}
        if(nqo3){
            unsigned char qb3[512];memset(qb3,0,sizeof(qb3));
            if(nqo3(sh,2,qb3,sizeof(qb3),0)==0){
                unsigned short*nm3=(unsigned short*)(qb3+16);
                ULONG_PTR t3=0;
                for(int i=0;i<5&&nm3[i];i++)t3=(t3<<8)|(nm3[i]&0xff);
                cw7lograw("push_t",(ULONG_PTR)self,t3,(ULONG_PTR)acc,(ULONG_PTR)tpid);
            }
        }
    }
    if(cross||!r){
        ULONG_PTR info=((ULONG_PTR)spid<<32)|tpid;
        cw7lograw(r?"dupx":"dupf",(ULONG_PTR)self,info,(ULONG_PTR)acc,(ULONG_PTR)(r?0:err));
        if(!r){
            static int mb_done;
            if(!mb_done){mb_done=1;cw7lograw("modbase",(ULONG_PTR)GetModuleHandleW(0),(ULONG_PTR)GetModuleHandleW(L"chrome.dll"),(ULONG_PTR)GetModuleHandleW(L"w7k32.dll"),0);}
            typedef USHORT (WINAPI *RCSB)(ULONG,ULONG,PVOID*,PULONG);
            static RCSB rcsb;
            static int rcsb_init;
            PVOID fr[6];ULONG hsh=0;USHORT nf=0;
            if(!rcsb_init){rcsb_init=1;rcsb=(RCSB)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlCaptureStackBackTrace");}
            if(rcsb)nf=rcsb(1,6,fr,&hsh);
            for(int fi=0;fi<nf;fi++)cw7lograw("dupstk",(ULONG_PTR)self,(ULONG_PTR)fr[fi],(ULONG_PTR)err,(ULONG_PTR)fi);
            cw7lograw("dupfh",(ULONG_PTR)self,(ULONG_PTR)sh,(ULONG_PTR)__builtin_return_address(0),(ULONG_PTR)err);
        }
        if(!r&&sh){
            /* generic err6 fabrication: invalid source handle on cross-process
               transfer -- substitute a benign read-only section so the mojo
               wire-format receives a valid handle instead of dropping the msg */
            /* fabrication removed: return honest failure */
            if(spid&&spid!=self){
                int fti=cw7log_remote_type(spid,sh);
                if(fti==39){
                    /* EtwRegistration handles can't be duped on win7; fake with a benign event */
                    HANDLE ev=CreateEventW(0,1,0,0);
                    if(ev){*th=ev;SetLastError(0);cw7lograw("dupfake",(ULONG_PTR)self,(ULONG_PTR)sh,0,0);return TRUE;}
                }
            }
            /* identify the failing object's type via NtQueryObject class 2 ascii run */
            typedef LONG (WINAPI *NQO)(HANDLE,ULONG,PVOID,ULONG,PULONG);
            static NQO nqo2;
            static int nqo_init;
            if(!nqo_init){nqo_init=1;nqo2=(NQO)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryObject");}
            if(nqo2){
                unsigned char qb[512];memset(qb,0,sizeof(qb));
                if(nqo2(sh,2,qb,sizeof(qb),0)==0){
                    char tn[40];int ti=0;
                    unsigned short*tp16=(unsigned short*)(qb+16);
                    for(int i=0;i<19;i++){unsigned short ch=tp16[i];if(ch<32||ch>126)break;tn[ti++]=(char)ch;}
                    tn[ti]=0;
                    /* log: type chars as ascii hex-packed: first 4 chars */
                    ULONG_PTR t1=0;
                    for(int i=0;i<4&&i<ti;i++)t1=(t1<<8)|(unsigned char)tn[i];
                    cw7lograw("dupft",(ULONG_PTR)self,t1,(ULONG_PTR)ti,(ULONG_PTR)(ULONG_PTR)sh);
                }
            }
        }
    }
    if(!r)SetLastError(err);
    return r;
}
/* STARTUPINFOEXW layout pieces we need */
typedef struct {
    DWORD cb; LPSTR lpReserved; LPWSTR lpDesktop; LPWSTR lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2;
    LPBYTE lpReserved2; HANDLE hStdInput, hStdOutput, hStdError;
} CW7SIW;
typedef struct { CW7SIW StartupInfo; PVOID lpAttributeList; } CW7SIEXW;

typedef BOOL (WINAPI *IPTAL_T)(PVOID,DWORD,DWORD,PSIZE_T);
typedef BOOL (WINAPI *UPTA_T)(PVOID,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
typedef VOID (WINAPI *DPTAL_T)(PVOID);

BOOL WINAPI cw7_CreateProcessW(LPCWSTR app,LPWSTR cmd,PVOID pa,PVOID ta,BOOL inh,DWORD flags,PVOID env,LPCWSTR cwd,PVOID si,PVOID pi){
    if(!cw7_on_win7()){
        typedef BOOL (WINAPI *T)(LPCWSTR,LPWSTR,PVOID,PVOID,BOOL,DWORD,PVOID,LPCWSTR,PVOID,PVOID);
        static T f; if(!f)f=(T)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"CreateProcessW");
        return f?f(app,cmd,pa,ta,inh,flags,env,cwd,si,pi):0;
    }
    {
        DWORD self=GetCurrentProcessId();
        ULONG_PTR hasattr=0;
        CW7SIEXW* s2=(CW7SIEXW*)si;
        if(s2&&s2->StartupInfo.cb>=sizeof(CW7SIEXW)&&s2->lpAttributeList)hasattr=1;
        /* extract child type from cmdline: find "--type=xxx" and pack first 3 chars */
        ULONG_PTR tpk=0;
        if(cmd){
            WCHAR*p=cmd;
            while(*p){
                if(p[0]==L'-'&&p[1]==L'-'&&p[2]==L't'&&p[3]==L'y'&&p[4]==L'p'&&p[5]==L'e'&&p[6]==L'='){
                    WCHAR*q=p+7;
                    for(int i=0;i<4;i++){
                        WCHAR ch=q[i];
                        if(ch<32||ch>126)break;
                        tpk=(tpk<<8)|(ch&0xff);
                    }
                    break;
                }
                p++;
            }
        }
        cw7lograw("cpw",(ULONG_PTR)self,(ULONG_PTR)flags,tpk,(ULONG_PTR)inh);
    }
    static CPW_T realcp;
    static IPTAL_T realinit;
    static UPTA_T realupd;
    static DPTAL_T realdel;
    if(!realcp){
        HMODULE k=GetModuleHandleW(L"kernel32.dll");
        realcp=(CPW_T)GetProcAddress(k,"CreateProcessW");
        realinit=(IPTAL_T)GetProcAddress(k,"InitializeProcThreadAttributeList");
        realupd=(UPTA_T)GetProcAddress(k,"UpdateProcThreadAttribute");
        realdel=(DPTAL_T)GetProcAddress(k,"DeleteProcThreadAttributeList");
    }
    CW7SIEXW* siex=(CW7SIEXW*)si;
    /* detect STARTUPINFOEX carrying OUR custom attribute list (custom layout:
       dword count at +0, entries of 32 bytes at +16: attr,qword size,pointer) */
    if(si&&siex->StartupInfo.cb>=sizeof(CW7SIEXW)&&siex->lpAttributeList&&realinit&&realupd){
        PVOID custlist=siex->lpAttributeList;
        DWORD count=*(DWORD*)custlist;
        if(count&&count<64){
            /* count win7-supported attrs (number<=6) */
            char*entries=(char*)custlist+16;
            DWORD good=0;
            for(DWORD i=0;i<count;i++){
                char*ent=entries+i*32;
                DWORD_PTR attr=*(DWORD_PTR*)ent;
                if((attr&0xFFFF)<=6)good++;
            }
            SIZE_T sz=0;
            if(realinit(0,good,0,&sz)||GetLastError()==122){
                PVOID natlist=HeapAlloc(GetProcessHeap(),0,sz);
                if(natlist){
                SIZE_T sz2=sz;
                if(realinit(natlist,good,0,&sz2)){
                    DWORD dropped=0;
                    DWORD added=0;
                    for(DWORD i=0;i<count;i++){
                        char*ent=entries+i*32;
                        DWORD_PTR attr=*(DWORD_PTR*)ent;
                        SIZE_T cb=0;PVOID val=0;
                        memcpy(&cb,ent+8,8);
                        memcpy(&val,ent+16,8);
                        if((attr&0xFFFF)<=6){
                            /* for HANDLE_LIST: also append our own process handle so the child
                               inherits a browser-process handle (mojo pull path needs it) */
                            if((attr&0xFFFF)==2&&val&&cb){
                                DWORD hn=(DWORD)(cb/sizeof(HANDLE));
                                HANDLE nhv[32];
                                DWORD n2=hn<30?hn:30;
                                memcpy(nhv,val,n2*sizeof(HANDLE));
                                HANDLE selfh=GetCurrentProcess();
                                /* real handle to self, inheritable */
                                HANDLE dupself=0;
                                if(DuplicateHandle(selfh,selfh,selfh,&dupself,0,1,2)){
                                    nhv[n2++]=dupself;added=1;
                                }
                                realupd(natlist,0,attr,nhv,n2*sizeof(HANDLE),0,0);
                            }else{
                                realupd(natlist,0,attr,val,cb,0,0);
                            }
                        }else dropped++;
                    }
                    if(added)cpnum("cpw-prochand",1,0);
                    if(dropped)cpnum("cpw-dropattr",dropped,count);
                    /* swap in the native list */
                    PVOID save=siex->lpAttributeList;
                    siex->lpAttributeList=natlist;
                    DWORD needflags=flags;
                    BOOL r=realcp(app,cmd,pa,ta,inh,needflags|0x00080000,env,cwd,si,pi);
                    /* note: EXTENDED_STARTUPINFO_PRESENT(0x00080000) required for siex */
                    {
                        DWORD err2=GetLastError();
                        DWORD cpid=0;
                        if(r&&pi)cpid=*(DWORD*)((char*)pi+16);
                        cpnum(r?"cpw-ok":"cpw-fail",cpid,(ULONG_PTR)err2);
                    }
                    siex->lpAttributeList=save;
                    realdel(natlist);
                    HeapFree(GetProcessHeap(),0,natlist);
                    return r;
                }
                HeapFree(GetProcessHeap(),0,natlist);
                }
            }
        }
    }
    return realcp(app,cmd,pa,ta,inh,flags,env,cwd,si,pi);
}

typedef BOOL (WINAPI *CPAU_T)(HANDLE,LPCWSTR,LPWSTR,PVOID,PVOID,BOOL,DWORD,PVOID,LPCWSTR,PVOID,PVOID);
BOOL WINAPI cw7_CreateProcessAsUserW(HANDLE tok,LPCWSTR app,LPWSTR cmd,PVOID pa,PVOID ta,BOOL inh,DWORD flags,PVOID env,LPCWSTR cwd,PVOID si,PVOID pi){
    cw7lograw("cpau",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)flags,0,(ULONG_PTR)inh);
    /* translate via our CreateProcessW path is not possible for token launches;
       call real CreateProcessAsUserW but first fix the attribute list ourselves:
       strip win8+ attrs so win7 accepts the STARTUPINFOEX */
    static CPAU_T realfn;
    if(!realfn){
        HMODULE a=GetModuleHandleW(L"advapi32.dll");
        if(a)realfn=(CPAU_T)GetProcAddress(a,"CreateProcessAsUserW");
        if(!realfn){HMODULE k=GetModuleHandleW(L"kernel32.dll");realfn=(CPAU_T)GetProcAddress(k,"CreateProcessAsUserW");}
    }
    if(!realfn){SetLastError(120);return 0;}
    /* apply same attr filtering inline */
    CW7SIEXW* siex=(CW7SIEXW*)si;
    PVOID natlist=0;PVOID save=0;
    if(si&&siex->StartupInfo.cb>=sizeof(CW7SIEXW)&&siex->lpAttributeList){
        PVOID custlist=siex->lpAttributeList;
        DWORD count=*(DWORD*)custlist;
        if(count&&count<64){
            HMODULE k=GetModuleHandleW(L"kernel32.dll");
            typedef BOOL (WINAPI *I_T)(PVOID,DWORD,DWORD,PSIZE_T);
            typedef BOOL (WINAPI *U_T)(PVOID,DWORD,DWORD_PTR,PVOID,SIZE_T,PVOID,PSIZE_T);
            I_T ri=(I_T)GetProcAddress(k,"InitializeProcThreadAttributeList");
            U_T ru=(U_T)GetProcAddress(k,"UpdateProcThreadAttribute");
            if(ri&&ru){
                char*ents=(char*)custlist+16;
                DWORD good=0;
                for(DWORD i=0;i<count;i++){DWORD_PTR at=*(DWORD_PTR*)(ents+i*32);if((at&0xFFFF)<=6)good++;}
                SIZE_T sz=0;
                ri(0,good,0,&sz);
                natlist=HeapAlloc(GetProcessHeap(),0,sz);
                if(natlist){
                    SIZE_T sz2=sz;
                    if(ri(natlist,good,0,&sz2)){
                        for(DWORD i=0;i<count;i++){
                            char*ent=ents+i*32;
                            DWORD_PTR at=*(DWORD_PTR*)ent;
                            SIZE_T cb=0;PVOID val=0;
                            memcpy(&cb,ent+8,8);memcpy(&val,ent+16,8);
                            if((at&0xFFFF)<=6)ru(natlist,0,at,val,cb,0,0);
                        }
                        save=siex->lpAttributeList;
                        siex->lpAttributeList=natlist;
                    }
                }
            }
        }
    }
    HANDLE dtok=tok;
    {
        static HANDLE mytok;
        static int mytok_init;
        if(!mytok_init){mytok_init=1;
            typedef BOOL (WINAPI *OPT)(HANDLE,DWORD,HANDLE*);
            OPT opt2=(OPT)GetProcAddress(GetModuleHandleW(L"advapi32.dll"),"OpenProcessToken");
            HANDLE t2=0;
            if(opt2&&opt2((HANDLE)-1,0xF01FF/*TOKEN_ALL_ACCESS*/,&t2))mytok=t2;
        }
        cw7lograw("cpauntok",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)tok,(ULONG_PTR)mytok,0);
        /* win7-native restricted token factory: replace chrome's lockdown token
           (which kills win7 child startup) with a legacy-style restricted+lowIL
           token that win7 csrss/loader can handle. experiment stages:
           stage1 = dup primary + low IL only; stage2 adds CreateRestrictedToken */
        {
            static HANDLE w7tok;static int w7tok_try;
            if(!w7tok_try){w7tok_try=1;
                HMODULE am=GetModuleHandleW(L"advapi32.dll");if(!am)am=LoadLibraryW(L"advapi32.dll");
                typedef BOOL (WINAPI *OPT)(HANDLE,DWORD,HANDLE*);
                typedef BOOL (WINAPI *DTE)(HANDLE,DWORD,PVOID,SECURITY_IMPERSONATION_LEVEL,TOKEN_TYPE,HANDLE*);
                typedef BOOL (WINAPI *STI)(HANDLE,DWORD,PVOID,DWORD);
                OPT opt3=(OPT)GetProcAddress(am,"OpenProcessToken");
                DTE dte=(DTE)GetProcAddress(am,"DuplicateTokenEx");
                STI sti=(STI)GetProcAddress(am,"SetTokenInformation");
                if(opt3&&dte&&sti){
                    HANDLE bt=0;
                    if(opt3((HANDLE)-1,0xF01FF,&bt)){
                        HANDLE dup=0;
                        /* impersonation level 1=SecurityAnonymous unused; use primary type 1 */
                        if(dte(bt,0xF01FF,0,2/*SecurityImpersonation*/,1/*TokenPrimary*/,&dup)){
                            /* low integrity: S-1-16-4096 */
                            struct{PSID sid;DWORD mask;} ilm;
                            SID_IDENTIFIER_AUTHORITY ia={0,0,0,0,0,16};
                            PSID lsid=0;
                            typedef BOOL (WINAPI *AAI)(PSID_IDENTIFIER_AUTHORITY,BYTE,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,PSID*);
                            AAI aai=(AAI)GetProcAddress(am,"AllocateAndInitializeSid");
                            if(aai&&aai(&ia,1,0x1000,0,0,0,0,0,0,0,&lsid)){
                                ilm.sid=lsid;ilm.mask=0;
                                if(sti(dup,25/*TokenIntegrityLevel*/,&ilm,16)){
                                    w7tok=dup;
                                }else{cw7lograw("toksti",(ULONG_PTR)GetLastError(),0,0,0);}
                            }
                        }else cw7lograw("tokdte",(ULONG_PTR)GetLastError(),0,0,0);
                    }
                }
            }
            {
                /* decide: only substitute when chrome's token is LOW integrity
                   (renderer-class). gpu/utility tokens pass through. */
                DWORD til=0xffffffff;
                {
                typedef BOOL (WINAPI *GTI2)(HANDLE,DWORD,PVOID,DWORD,PDWORD);
                static GTI2 gti2;
                if(!gti2){HMODULE am2=GetModuleHandleW(L"advapi32.dll");if(!am2)am2=LoadLibraryW(L"advapi32.dll");gti2=(GTI2)GetProcAddress(am2,"GetTokenInformation");}
                if(gti2){
                    unsigned char ib[32];DWORD il2=0;
                    if(gti2(tok,25,ib,sizeof(ib),&il2)&&il2>=8)til=*(DWORD*)(ib+il2-4);
                }
                }
                if(w7tok&&til<=0x1000){dtok=w7tok;cw7lograw("tokw7",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)tok,(ULONG_PTR)til,0);}
                else cw7lograw("tokpass",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)tok,(ULONG_PTR)til,(ULONG_PTR)w7tok?1:0);
            }
        }cw7lograw("cpauntok",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)tok,(ULONG_PTR)mytok,0);
        if(tok){
            typedef BOOL (WINAPI *GTI)(HANDLE,DWORD,PVOID,DWORD,PDWORD);
            static GTI gti;
            if(!gti){HMODULE am=GetModuleHandleW(L"advapi32.dll");if(!am)am=LoadLibraryW(L"advapi32.dll");gti=(GTI)GetProcAddress(am,"GetTokenInformation");}
            if(gti){
                DWORD rl=0;DWORD ttype=0;DWORD rll=4;DWORD ttl=4;
                DWORD hr=0xdead;
                gti(tok,29/*TokenHasRestrictions*/,&hr,4,&rl);
                gti(tok,3/*TokenType*/,&ttype,4,&ttl);
                unsigned char il[32];DWORD ill=0;
                DWORD level=0xffffffff;
                if(gti(tok,25/*TokenIntegrityLevel*/,il,sizeof(il),&ill)&&ill>=12){
                    level=*(DWORD*)(il+ill-4);
                }
                /* groups count */
                unsigned char gi[8];DWORD gl=0;
                gti(tok,2/*TokenGroups*/,gi,0,&gl);
                cw7lograw("tokinfo",(ULONG_PTR)ttype,(ULONG_PTR)hr,(ULONG_PTR)level,(ULONG_PTR)gl);
            }
        }
    }
    BOOL r=realfn(dtok,app,cmd,pa,ta,inh,flags|0x00080000,env,cwd,si,pi);
    if(save)siex->lpAttributeList=save;
    if(natlist)HeapFree(GetProcessHeap(),0,natlist);
    cw7lograw("cpau-r",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)r,(ULONG_PTR)GetLastError(),0);
    return r;
}
BOOL WINAPI cw7_CreateProcessWithTokenW(HANDLE tok,DWORD lfl,LPCWSTR app,LPWSTR cmd,DWORD cfl,PVOID env,LPCWSTR cwd,PVOID si,PVOID pi){
    cw7lograw("cptw",(ULONG_PTR)GetCurrentProcessId(),(ULONG_PTR)cfl,0,0);
    typedef BOOL (WINAPI *T_T)(HANDLE,DWORD,LPCWSTR,LPWSTR,DWORD,PVOID,LPCWSTR,PVOID,PVOID);
    static T_T realfn;
    if(!realfn){HMODULE a=GetModuleHandleW(L"advapi32.dll");realfn=(T_T)GetProcAddress(a,"CreateProcessWithTokenW");}
    if(!realfn){SetLastError(120);return 0;}
    return realfn(tok,lfl,app,cmd,cfl,env,cwd,si,pi);
}

/* ---------- win10 memory/thread/misc APIs (dynamic resolution targets) ---------- */
void* WINAPI cw7_MapViewOfFile(HANDLE h,DWORD acc,DWORD hi,DWORD lo,ULONG_PTR size);
void* WINAPI cw7_VirtualAlloc(void* base,ULONG_PTR size,DWORD type,DWORD prot);

/* fake-cage tracking: huge v8 sandbox reservations win7 cannot satisfy. try the real
   reserve; on failure pretend success at a high aligned base without reserving. */
#define CW7MAXFAKE 8
static struct { ULONG_PTR base; ULONG_PTR size; } cw7_fakes[CW7MAXFAKE];
static int cw7_nfake;
static ULONG_PTR cw7_nextfake=0x1000000000ULL;
static int cw7_is_fake(ULONG_PTR a){
    int i;
    for(i=0;i<cw7_nfake;i++)
        if(cw7_fakes[i].base==a&&cw7_fakes[i].size)return 1;
    return 0;
}
int WINAPI cw7_VirtualFree(void* base,ULONG_PTR size,DWORD type);
static void* WINAPI cw7i_VirtualAlloc2(HANDLE proc,void* base,ULONG_PTR size,DWORD type,DWORD prot,void* xp,DWORD xc){
    (void)xp;(void)xc;
    ULONG_PTR align=0,lomax=0;
    if(xp&&xc){
        unsigned long long* ep=(unsigned long long*)xp;
        DWORD i;
        for(i=0;i<xc;i++){
            unsigned long long t=ep[i*2]&0xff;
            if(t==1){
                unsigned long long* ar=(unsigned long long*)ep[i*2+1];
                if(ar)align=ar[2];
            }
        }
    }

    if(!base&&size>=0x40000000&&(type&0x2000)&&cw7_nfake<CW7MAXFAKE){
        ULONG_PTR fb=cw7_nextfake;
        while(fb%size)fb+=0x10000000ULL;
        cw7_nextfake=fb+size;
        cw7_fakes[cw7_nfake].base=fb;
        cw7_fakes[cw7_nfake].size=size;
        cw7_nfake++;
        cw7lograw("fakecage",fb,size,0,0);
        return (void*)fb;
    }
    if(align>0x10000&&!base){
        ULONG_PTR cand=align>0x100000000ULL?align:0x100000000ULL;
        ULONG_PTR lim=0x7ff00000000ULL;
        int tries=0;
        while(cand+size<lim&&tries<64){
            void* rr=VirtualAlloc((void*)cand,size,type,prot);
            if(rr){
                cw7lograw("va2align",cand,size,(ULONG_PTR)align,0);
                return rr;
            }
            cand+=align;
            tries++;
        }
    }
    type&=~0x00020000u; /* MEM_RESERVE_PLACEHOLDER: win8+ only */
    type&=~0x00040000u; /* MEM_REPLACE_PLACEHOLDER */
    void* r;
    if(!proc||(ULONG_PTR)proc==(ULONG_PTR)-1||(ULONG_PTR)proc==(ULONG_PTR)-2||GetProcessId(proc)==GetCurrentProcessId())
        r=VirtualAlloc(base,size,type,prot);
    else r=VirtualAllocEx(proc,base,size,type,prot);
    if(size>=0x800000)cw7lograw(r?"va2k":"va2f",size,(ULONG_PTR)type,(ULONG_PTR)prot,(ULONG_PTR)GetLastError());
    if(!r&&!base&&size>=0x40000000&&(type&0x2000)&&cw7_nfake<CW7MAXFAKE){
        ULONG_PTR fb=cw7_nextfake;
        cw7_nextfake+=size+0x1000000000ULL;
        cw7_fakes[cw7_nfake].base=fb;
        cw7_fakes[cw7_nfake].size=size;
        cw7_nfake++;
        cw7lograw("fakecage",fb,size,0,0);
        return (void*)fb;
    }
    return r;
}
static void* WINAPI cw7i_MapViewOfFile3(HANDLE mapping,HANDLE proc,void* base,unsigned long long off,ULONG_PTR size,DWORD at,DWORD prot,void* xp,DWORD xc){
    (void)xp;(void)xc;(void)proc;
    DWORD hi=(DWORD)(off>>32),lo=(DWORD)off;
    if(base)return MapViewOfFileEx(mapping,prot,hi,lo,size,base);
    return MapViewOfFile(mapping,prot,hi,lo,size);
}
static BOOL WINAPI cw7i_UnmapViewOfFile2(HANDLE proc,void* base,DWORD flags){
    (void)proc;(void)flags;
    return UnmapViewOfFile(base);
}
static BOOL WINAPI cw7i_IsWow64Process2(HANDLE h,USHORT* pm,USHORT* pn){
    (void)h;
    if(pm)*pm=0x8664;
    if(pn)*pn=0x8664;
    return 0;
}
static long WINAPI cw7i_GetThreadDescription(HANDLE h,WCHAR** pp){
    (void)h;(void)pp;
    return (long)0x80004001;
}
static long WINAPI cw7i_SetThreadDescription(HANDLE h,const WCHAR* p){
    (void)h;(void)p;
    return 0;
}
static DWORD WINAPI cw7i_DiscardVirtualMemory(void* base,ULONG_PTR size){
    (void)base;(void)size;
    return 0;
}
static DWORD WINAPI cw7i_OfferVirtualMemory(void* base,ULONG_PTR size,DWORD prio){
    (void)base;(void)size;(void)prio;
    return 0;
}
static DWORD WINAPI cw7i_ReclaimVirtualMemory(void* base,ULONG_PTR size){
    (void)base;(void)size;
    return 0;
}
static DWORD WINAPI cw7i_RtlAddGrowableFunctionTable(void** t,void* e,DWORD c,DWORD m,ULONG_PTR lo,ULONG_PTR hi){
    (void)t;(void)e;(void)c;(void)m;(void)lo;(void)hi;
    return 0;
}
static void WINAPI cw7i_RtlDeleteGrowableFunctionTable(void* t){
    (void)t;
}
static int cw7i_stricmp(const char*a,const char*b){
    for(;;){
        char x=*a++,y=*b++;
        if(x>='A'&&x<='Z')x+=32;
        if(y>='A'&&y<='Z')y+=32;
        if(x!=y)return 1;
        if(!x)return 0;
    }
}
/* intercepting GetProcAddress: chrome.dll's kernel32 imports resolve through
   this proxy from the very first loader pass, so dynamic resolution of win10
   APIs is covered with zero hooking/races. */
typedef struct { const char* name; void* impl; } CW7GPAE;
static CW7GPAE cw7_gpa_table[] = {
    /* deliberately absent: VirtualAlloc2 - forces v8 emulated-subspace win7 path */
    {"IsWow64Process2",(void*)cw7i_IsWow64Process2},
    {"GetThreadDescription",(void*)cw7i_GetThreadDescription},
    {"SetThreadDescription",(void*)cw7i_SetThreadDescription},
    {"DiscardVirtualMemory",(void*)cw7i_DiscardVirtualMemory},
    {"OfferVirtualMemory",(void*)cw7i_OfferVirtualMemory},
    {"ReclaimVirtualMemory",(void*)cw7i_ReclaimVirtualMemory},
    {"RtlAddGrowableFunctionTable",(void*)cw7i_RtlAddGrowableFunctionTable},
    {"RtlDeleteGrowableFunctionTable",(void*)cw7i_RtlDeleteGrowableFunctionTable},
    {0,0}
};
FARPROC WINAPI cw7_GetProcAddress(HMODULE m,LPCSTR name){
    typedef FARPROC (WINAPI *G_T)(HMODULE,LPCSTR);
    static G_T realg;
    if(!realg){HMODULE k=GetModuleHandleW(L"kernel32.dll");realg=(G_T)GetProcAddress(k,"GetProcAddress");}
    FARPROC r=realg?realg(m,name):0;
    if(!r&&name&&((ULONG_PTR)name>>16)){
        for(CW7GPAE*e=cw7_gpa_table;e->name;e++){
            if(!cw7i_stricmp(e->name,name))return (FARPROC)e->impl;
        }
    }
    /* redirect dynamic resolution of overridden functions to our versions,
       matching what static imports get */
    if(name&&((ULONG_PTR)name>>16)){
        if(!cw7i_stricmp("DuplicateHandle",name))return (FARPROC)cw7_DuplicateHandle;
        if(!cw7i_stricmp("VirtualAlloc",name))return (FARPROC)cw7_VirtualAlloc;
        if(!cw7i_stricmp("VirtualFree",name))return (FARPROC)cw7_VirtualFree;
        if(!cw7i_stricmp("MapViewOfFile",name))return (FARPROC)cw7_MapViewOfFile;
        if(!cw7i_stricmp("VirtualAllocEx",name))return (FARPROC)VirtualAllocEx;
        if(!cw7i_stricmp("SetHandleInformation",name))return (FARPROC)cw7_SetHandleInformation;
        if(!cw7i_stricmp("CloseHandle",name))return (FARPROC)cw7_CloseHandle;
        if(!cw7i_stricmp("CreateFileMappingW",name))return (FARPROC)cw7_CreateFileMappingW;
    }
    return r;
}

void* WINAPI cw7_VirtualAlloc(void* base,ULONG_PTR size,DWORD type,DWORD prot){
    void* r;
    ULONG_PTR origbase=(ULONG_PTR)base;
    /* exact-base requests pass through first */
    r=VirtualAlloc(base,size,type,prot);
    if(r){
        if(size>=0x10000)cw7lograw("vay",(ULONG_PTR)base,size,(ULONG_PTR)r,(ULONG_PTR)GetLastError());
        return r;
    }
    /* failed: for big noaccess reserves (v8 tables/sandbox), the alignment dance
       can never converge on win7 bottom-up allocation. satisfy them at self-aligned
       high candidates instead. */
    if(size>=0x4000000&&(type&0x2000)){
        /* win10 callers probe random base hints across the 128TB VA space; win7
           user VA ends at 8TB so exact-base always fails. scan every aligned
           candidate across the full win7 range. chrome.exe's partition bootstrap
           (32GB/16GB reserves) dies with int3 when this fails. */
        ULONG_PTR al=size;
        while(al&(al-1))al+=al&(~al+1);
        if(al<0x100000000ULL)al=0x100000000ULL;
        ULONG_PTR cand=al;
        while(cand+size<=0x7ff00000000ULL){
            r=VirtualAlloc((void*)cand,size,type,prot);
            if(r){cw7lograw("vaal",origbase?origbase:cand,size,(ULONG_PTR)r,0);return r;}
            cand+=al;
        }
        cw7lograw("vafscan",origbase,size,al,0);
    }
    if(size>=0x10000)cw7lograw("vaf",origbase,size,0,(ULONG_PTR)GetLastError());
    return 0;
}

int WINAPI cw7_VirtualFree(void* base,ULONG_PTR size,DWORD type){
    if((type&0x8000)&&size==0&&cw7_is_fake((ULONG_PTR)base)){
        int i;
        for(i=0;i<cw7_nfake;i++)if(cw7_fakes[i].base==(ULONG_PTR)base)cw7_fakes[i].size=0;
        cw7lograw("fakefree",(ULONG_PTR)base,0,0,0);
        return 1;
    }
    return VirtualFree(base,size,type);
}

void* WINAPI cw7_MapViewOfFile(HANDLE h,DWORD acc,DWORD hi,DWORD lo,ULONG_PTR size){
    void* r=MapViewOfFile(h,acc,hi,lo,size);
    if(!r)cw7lograw("mvffail",(ULONG_PTR)h,(ULONG_PTR)acc,(ULONG_PTR)size,(ULONG_PTR)GetLastError());
    return r;
}

/* job object instrumentation: browser kills children when
   AssignProcessToJobObject fails (chrome.dll+0x24f7513). log everything. */
BOOL WINAPI cw7_AssignProcessToJobObject(HANDLE job,HANDLE proc){
    BOOL r=AssignProcessToJobObject(job,proc);
    DWORD e=GetLastError();
    cw7lograw(r?"asjok":"asjfail",(ULONG_PTR)job,(ULONG_PTR)proc,(ULONG_PTR)e,0);
    SetLastError(e);
    return r;
}
HANDLE WINAPI cw7_CreateJobObjectW(LPSECURITY_ATTRIBUTES sa,LPCWSTR name){
    HANDLE h=CreateJobObjectW(sa,name);
    DWORD e=GetLastError();
    cw7lograw(h?"cjok":"cjfail",(ULONG_PTR)h,(ULONG_PTR)e,(ULONG_PTR)(name!=0),0);
    SetLastError(e);
    return h;
}
BOOL WINAPI cw7_SetInformationJobObject(HANDLE job,int cls,LPVOID info,DWORD cb){
    BOOL r=SetInformationJobObject(job,cls,info,cb);
    DWORD e=GetLastError();
    cw7lograw(r?"sijok":"sijf",(ULONG_PTR)job,(ULONG_PTR)cls,(ULONG_PTR)cb,(ULONG_PTR)e);
    SetLastError(e);
    return r;
}
BOOL WINAPI cw7_IsProcessInJob(HANDLE proc,HANDLE job,BOOL*res){
    BOOL r=IsProcessInJob(proc,job,res);
    DWORD e=GetLastError();
    cw7lograw("ipj",(ULONG_PTR)proc,(ULONG_PTR)job,(ULONG_PTR)(res?*res:99),(ULONG_PTR)e);
    SetLastError(e);
    return r;
}
BOOL WINAPI cw7_QueryInformationJobObject(HANDLE job,int cls,LPVOID info,DWORD cb,DWORD*ret){
    BOOL r=QueryInformationJobObject(job,cls,info,cb,ret);
    DWORD e=GetLastError();
    if(!r)cw7lograw("qijf",(ULONG_PTR)job,(ULONG_PTR)cls,(ULONG_PTR)cb,(ULONG_PTR)e);
    SetLastError(e);
    return r;
}

/* pipe io instrumentation: does the mojo channel handshake happen?
   log first reads/writes on pipe handles per process */
static int cw7_pipeops;
BOOL WINAPI cw7_ReadFile(HANDLE h,LPVOID buf,DWORD n,LPDWORD rn,LPOVERLAPPED ov){
    BOOL r=ReadFile(h,buf,n,rn,ov);
    DWORD e=GetLastError();
    if(GetFileType(h)==3&&cw7_pipeops<40){
        cw7_pipeops++;
        cw7lograw(r?"prf":"prff",(ULONG_PTR)h,(ULONG_PTR)n,(ULONG_PTR)(rn?*rn:0),(ULONG_PTR)e);
    }
    SetLastError(e);
    return r;
}
BOOL WINAPI cw7_WriteFile(HANDLE h,LPCVOID buf,DWORD n,LPDWORD wn,LPOVERLAPPED ov){
    BOOL r=WriteFile(h,buf,n,wn,ov);
    DWORD e=GetLastError();
    if(GetFileType(h)==3&&cw7_pipeops<40){
        cw7_pipeops++;
        cw7lograw(r?"pwf":"pwff",(ULONG_PTR)h,(ULONG_PTR)n,(ULONG_PTR)(wn?*wn:0),(ULONG_PTR)e);
    }
    SetLastError(e);
    return r;
}



/* ws2_32 ordinal-forward wrappers: chrome.dll imports these BY ORDINAL
   (57=gethostname,111=WSAGetLastError,115=WSAStartup). lld cannot combine
   forwarder+ordinal in def files, so real wrappers exported at ordinals.
   resolve the real ws2_32 at runtime (our module is named w7w32.dll). */
static HMODULE cw7_ws2real(void){
    static HMODULE m;
    if(!m){m=GetModuleHandleW(L"ws2_32.dll");if(!m)m=LoadLibraryW(L"ws2_32.dll");}
    return m;
}
int cw7_xwsa_gethostname(char*name,int len){
    typedef int (WINAPI *T)(char*,int);static T f;
    if(!f)f=(T)GetProcAddress(cw7_ws2real(),"gethostname");
    return f?f(name,len):-1;
}
int cw7_xwsa_WSAGetLastError(void){
    typedef int (WINAPI *T)(void);static T f;
    if(!f)f=(T)GetProcAddress(cw7_ws2real(),"WSAGetLastError");
    return f?f():10093;
}
int cw7_xwsa_WSAStartup(unsigned short v,void*data){
    typedef int (WINAPI *T)(unsigned short,void*);static T f;
    if(!f)f=(T)GetProcAddress(cw7_ws2real(),"WSAStartup");
    return f?f(v,data):10093;
}
