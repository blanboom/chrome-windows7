// freestanding dll load probe, prints to stdout console
int _tls_index = 0;
typedef unsigned long long u64;
typedef unsigned long u32;
typedef unsigned short u16;
typedef void* HANDLE;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(u32);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void*, u32, u32*, void*);
__declspec(dllimport) void* __stdcall LoadLibraryExW(const u16*, HANDLE, u32);
__declspec(dllimport) u32 __stdcall GetLastError(void);
__declspec(dllimport) void* __stdcall LoadLibraryW(const u16*);
__declspec(dllimport) u16* __stdcall GetCommandLineW(void);
__declspec(dllimport) void __stdcall ExitProcess(u32);
__declspec(dllimport) u32 __stdcall GetModuleFileNameW(void*, u16*, u32);

static void print(HANDLE out, const char* s) {
    u32 n = 0; while (s[n]) n++;
    u32 w;
    WriteFile(out, s, n, &w, 0);
}
static void printnum(HANDLE out, u64 v) {
    char buf[24]; int i = 23; buf[i] = 0;
    if (!v) { print(out, "0"); return; }
    while (v && i > 0) { buf[--i] = '0' + (v % 10); v /= 10; }
    print(out, buf + i);
}
static void printhex(HANDLE out, u64 v) {
    char buf[20]; int i = 19; buf[i] = 0;
    const char* d = "0123456789abcdef";
    if (!v) { print(out, "0x0"); return; }
    while (v && i > 2) { buf[--i] = d[v & 15]; v >>= 4; }
    buf[--i] = 'x'; buf[--i] = '0';
    print(out, buf + i);
}

int mainCRTStartup(void) {
    HANDLE out = GetStdHandle((u32)-11);
    u16* cmd = GetCommandLineW();
    // skip exe token (quote aware), get arg1 = dll, optional arg2: 'a' = altered search
    u16* p = cmd;
    int argc = 0;
    u16* args[4] = {0, 0, 0, 0};
    while (*p && argc < 4) {
        while (*p == L' ') p++;
        if (!*p) break;
        if (*p == L'"') {
            p++;
            args[argc++] = p;
            while (*p && *p != L'"') p++;
            if (*p) *p++ = 0;
        } else {
            args[argc++] = p;
            while (*p && *p != L' ') p++;
            if (*p) *p++ = 0;
        }
    }
    if (argc < 2) { print(out, "usage: ldtest dllpath [a]\r\n"); ExitProcess(9); }
    u16* dll = args[1];
    u32 flags = 0;
    if (argc >= 3 && args[2][0] == L'a') flags = 8;  // LOAD_WITH_ALTERED_SEARCH_PATH
    print(out, "loading ");
    // crude print of dll path chars
    {
        u16* q = dll; char cb[512]; int i = 0;
        while (*q && i < 500) { cb[i++] = (char)*q++; }
        cb[i] = 0;
        print(out, cb);
    }
    print(out, " flags=");
    printnum(out, flags);
    print(out, "\r\n");
    void* h;
    if (flags)
        h = LoadLibraryExW(dll, 0, flags);
    else
        h = LoadLibraryW(dll);
    u32 err = GetLastError();
    print(out, "handle=");
    printhex(out, (u64)h);
    print(out, " err=");
    printnum(out, err);
    print(out, " hexerr=");
    printhex(out, err);
    print(out, "\r\n");
    ExitProcess(0);
    return 0;
}
