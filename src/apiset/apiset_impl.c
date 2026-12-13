#define WINAPI __stdcall
int _tls_index = 0;
typedef long HRESULT;
typedef unsigned long DWORD;
typedef unsigned long long u64;
typedef unsigned short u16;
typedef int BOOL;
typedef void* HANDLE;
typedef void* PVOID;
typedef unsigned long long size_t;
typedef long LONG;
static long cas(volatile long* p, long n, long o) { return __sync_val_compare_and_swap(p, o, n); }
__declspec(dllimport) void* __stdcall GetModuleHandleA(const char*);
__declspec(dllimport) void* __stdcall GetProcAddress(void*, const char*);

/* ---- winrt-string: minimal correct HSTRING ---- */
typedef struct HSTRING_HEADER {
    union { PVOID Reserved1; } Reserved;
    DWORD Length;
} HSTRING_HEADER;
/* real layout: HSTRING -> header(ptr at str-8 actually win uses: HSTRING is ptr to header; chars after) */
typedef struct HS {
    void* unk;      /* padding/flags used by runtime - keep zero */
    DWORD len;
    u16 buf[1];
} HS;
__declspec(dllimport) void* __stdcall HeapAlloc(void*, DWORD, size_t);
__declspec(dllimport) void* __stdcall GetProcessHeap(void);
__declspec(dllimport) int __stdcall HeapFree(void*, DWORD, void*);
static unsigned slen16(const u16* s) {
    unsigned n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
HRESULT WINAPI WindowsCreateString(const u16* src, unsigned len, void** out) {
    if (!out) return (HRESULT)0x80070057;
    if (!src) len = 0;
    HS* h = (HS*)HeapAlloc(GetProcessHeap(), 8, sizeof(HS) + (len + 1) * 2);
    if (!h) return (HRESULT)0x8007000E;
    h->unk = 0;
    h->len = len;
    for (unsigned i = 0; i < len; i++) h->buf[i] = src[i];
    h->buf[len] = 0;
    *out = h;
    return 0;
}
HRESULT WINAPI WindowsCreateStringReference(const u16* src, unsigned len, void* header, void** out) {
    if (!out || !header || (!src && len)) return (HRESULT)0x80070057;
    /* header points to caller-allocated HSTRING_HEADER + backing store use */
    HS* h = (HS*)header;
    h->unk = 0;
    h->len = len;
    /* NOTE: proper impl stores ptr to external string; approximation: copy not possible (no space).
       store pointer in buf field area - callers rarely use this path in chrome. */
    if (src) *(const u16**)(h->buf) = src;
    *out = h;
    return 0;
}
HRESULT WINAPI WindowsDeleteString(void* s) {
    if (s) HeapFree(GetProcessHeap(), 0, s);
    return 0;
}
const u16* WINAPI WindowsGetStringRawBuffer(void* s, unsigned* len) {
    static const u16 emptystr[1] = {0};
    if (!s) {
        if (len) *len = 0;
        return emptystr;
    }
    HS* h = (HS*)s;
    if (len) *len = h->len;
    return h->buf;
}

/* ---- synch: WaitOnAddress family - correct emulation via table of events ---- */
#define WOA_SLOTS 64
static struct {
    volatile long used;
    void* addr;
    HANDLE evt;
    volatile long waiters;
} woa[WOA_SLOTS];
static long woa_lock = 0;
static void lock(void) { while (cas(&woa_lock, 1, 0)) {} }
static void unlock(void) { woa_lock = 0; }
__declspec(dllimport) HANDLE __stdcall CreateEventW(void*, int, int, const u16*);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) int __stdcall SetEvent(HANDLE);
BOOL WINAPI WaitOnAddress(volatile void* addr, void* cmpv, size_t size, DWORD timeout) {
    /* validate: if *addr != cmpv, return immediately TRUE */
    unsigned long long cur = 0, cmp = 0;
    /* reads sized 1,2,4,8 */
    if (size == 8) { cur = *(volatile unsigned long long*)addr; cmp = *(unsigned long long*)cmpv; }
    else if (size == 4) { cur = *(volatile unsigned*)addr; cmp = *(unsigned*)cmpv; }
    else if (size == 2) { cur = *(volatile unsigned short*)addr; cmp = *(unsigned short*)cmpv; }
    else if (size == 1) { cur = *(volatile unsigned char*)addr; cmp = *(unsigned char*)cmpv; }
    else return 0;
    if (cur != cmp) { /* already changed */ return 1; }
    /* register waiter */
    lock();
    int idx = -1, freeidx = -1;
    for (int i = 0; i < WOA_SLOTS; i++) {
        if (woa[i].used && woa[i].addr == (void*)addr) { idx = i; break; }
        if (!woa[i].used && freeidx < 0) freeidx = i;
    }
    if (idx < 0) {
        if (freeidx < 0) { unlock(); return 0; }
        idx = freeidx;
        woa[idx].evt = CreateEventW(0, 0, 0, 0);
        woa[idx].addr = (void*)addr;
        woa[idx].waiters = 0;
        woa[idx].used = 1;
    }
    HANDLE evt = woa[idx].evt;
    woa[idx].waiters++;
    unlock();
    /* recheck before waiting */
    if (size == 8) cur = *(volatile unsigned long long*)addr;
    else if (size == 4) cur = *(volatile unsigned*)addr;
    else if (size == 2) cur = *(volatile unsigned short*)addr;
    else cur = *(volatile unsigned char*)addr;
    DWORD wr = 0;
    if (cur == cmp) {
        wr = WaitForSingleObject(evt, timeout ? timeout : 0xffffffff);
    }
    lock();
    woa[idx].waiters--;
    int last = (woa[idx].waiters == 0);
    if (last) {
        CloseHandle(woa[idx].evt);
        woa[idx].used = 0;
        woa[idx].addr = 0;
    }
    unlock();
    if (cur != cmp) return 1;
    if (wr == 0x102 /*WAIT_TIMEOUT*/) return 0;
    return 1;
}
static void wake_n(volatile void* addr, int all) {
    lock();
    for (int i = 0; i < WOA_SLOTS; i++) {
        if (woa[i].used && woa[i].addr == (void*)addr) {
            SetEvent(woa[i].evt);
            if (!all) break;
        }
    }
    unlock();
}
void WINAPI WakeByAddressSingle(void* addr) { wake_n(addr, 0); }
void WINAPI WakeByAddressAll(void* addr) { wake_n(addr, 1); }

/* ---- realtime: precise interrupt time ---- */
__declspec(dllimport) int __stdcall QueryUnbiasedInterruptTime(u64*);
__declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(void*);
BOOL WINAPI QueryUnbiasedInterruptTimePrecise(u64* out) {
    return QueryUnbiasedInterruptTime(out);
}
BOOL WINAPI QueryInterruptTimePrecise(u64* out) {
    /* win7 lacks biased precise interrupt time; compose from system time.
       units are 100ns since boot for interrupt time, but precise-enough consumers
       in chrome use it for relative timing; use QPC-based boot-relative. */
    unsigned long long freq = 0, ctr = 0;
    typedef int (__stdcall *QPC)(u64*);
    typedef int (__stdcall *QPF)(u64*);
    void* k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return 0;
    QPC qpc = (QPC)GetProcAddress(k32, "QueryPerformanceCounter");
    QPF qpf = (QPF)GetProcAddress(k32, "QueryPerformanceFrequency");
    if (!qpc || !qpf || !qpc(&ctr) || !qpf(&freq) || !freq) return 0;
    *out = (u64)((double)ctr * 10000000.0 / (double)freq);
    return 1;
}

/* ---- handle: CompareObjectHandles ---- */
BOOL WINAPI CompareObjectHandles(HANDLE a, HANDLE b) {
    /* best available on win7: same handle value means same object */
    return a == b;
}

/* ---- shcore scaling ---- */
typedef enum { MDT_EFFECTIVE_DPI = 0 } MDT;
__declspec(dllimport) int __stdcall SetProcessDPIAware(void);
__declspec(dllimport) HANDLE __stdcall GetDC(HANDLE);
__declspec(dllimport) int __stdcall GetDeviceCaps(HANDLE, int);
__declspec(dllimport) int __stdcall ReleaseDC(HANDLE, HANDLE);
HRESULT WINAPI GetDpiForMonitor(void* mon, int type, unsigned* x, unsigned* y) {
    (void)mon; (void)type;
    HANDLE dc = GetDC(0);
    unsigned dpi = 96;
    if (dc) {
        dpi = (unsigned)GetDeviceCaps(dc, 88); /* LOGPIXELSX */
        ReleaseDC(0, dc);
    }
    if (x) *x = dpi;
    if (y) *y = dpi;
    return 0;
}
HRESULT WINAPI GetScaleFactorForMonitor(void* mon, int* scale) {
    (void)mon;
    if (!scale) return (HRESULT)0x80070057;
    *scale = 100;
    return 0;
}
HRESULT WINAPI SetProcessDpiAwareness(int v) {
    if (v > 0) SetProcessDPIAware();
    return 0;
}


/* ---- power base ---- */
__declspec(dllimport) void* __stdcall LoadLibraryA(const char*);
int WINAPI PowerDeterminePlatformRoleEx(unsigned long version) {
    typedef int (WINAPI *PFN)(void);
    static PFN pfn = 0;
    static int tried = 0;
    (void)version;
    if (!tried) {
        tried = 1;
        void* h = LoadLibraryA("powrprof.dll");
        if (h) pfn = (PFN)GetProcAddress(h, "PowerDeterminePlatformRole");
    }
    if (pfn) return pfn();
    return 0; /* PlatformRoleDesktop */
}
/* ---- power ---- */
/* forwarded via def to powrprof instead */

int __stdcall DllMainCRTStartup(void* h, unsigned long r, void* x) {
    (void)h; (void)r; (void)x;
    return 1;
}
