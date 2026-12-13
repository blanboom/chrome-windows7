int _tls_index = 0;
typedef unsigned long long u64;
typedef unsigned long u32;
typedef unsigned short u16;
typedef void* HANDLE;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(u32);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void*, u32, u32*, void*);
__declspec(dllimport) void* __stdcall LoadLibraryA(const char*);
__declspec(dllimport) void* __stdcall GetProcAddress(void*, const char*);
__declspec(dllimport) void __stdcall ExitProcess(u32);
__declspec(dllimport) u32 __stdcall GetLastError(void);

static void print(HANDLE out, const char* s) {
    u32 n = 0; while (s[n]) n++;
    u32 w;
    WriteFile(out, s, n, &w, 0);
}
static void printnum(HANDLE out, u64 v) {
    char buf[24]; int i = 23; buf[i] = 0;
    if (!v) { print(out, "0"); return; }
    while (v) { buf[--i] = '0' + (v % 10); v /= 10; }
    print(out, buf + i);
}

int mainCRTStartup(void) {
    HANDLE out = GetStdHandle((u32)-11);
    void* h = LoadLibraryA("kernel32.dll");
    typedef int (__stdcall *GLPIEx)(u32 rel, void* buf, u32* len);
    typedef int (__stdcall *GLPI)(void* buf, u32* len);
    GLPIEx f = (GLPIEx)GetProcAddress(h, "GetLogicalProcessorInformationEx");
    print(out, f ? "glpiex-ptr-ok\r\n" : "glpiex-null\r\n");
    if (f) {
        u32 len = 0;
        int r0 = f(0xffff, 0, &len); /* RelationAll */
        print(out, "probe len="); printnum(out, len);
        print(out, " r="); printnum(out, r0);
        print(out, " err="); printnum(out, GetLastError()); print(out, "\r\n");
        if (len) {
            static char buf[8192];
            int r1 = f(0xffff, buf, &len);
            print(out, "call r="); printnum(out, r1);
            print(out, " err="); printnum(out, GetLastError()); print(out, "\r\n");
            u32* e = (u32*)buf;
            print(out, "rel="); printnum(out, e[0]); print(out, " size="); printnum(out, e[1]); print(out, "\r\n");
        }
    }
    /* also try each relation kind 0..5 probe */
    for (u32 rel = 0; rel <= 5; rel++) {
        u32 len2 = 0;
        int rr = f(rel, 0, &len2);
        print(out, "rel"); printnum(out, rel);
        print(out, " len="); printnum(out, len2);
        print(out, " r="); printnum(out, rr);
        print(out, " err="); printnum(out, GetLastError()); print(out, "\r\n");
    }
    ExitProcess(0);
    return 0;
}
