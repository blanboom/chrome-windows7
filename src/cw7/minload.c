// minload.c - manually replicate loader import resolution for a target dll/exe.
// reads PE import + delay-import tables, resolves each, reports failures.
int _tls_index = 0;
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef void* HANDLE;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(u32);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void*, u32, u32*, void*);
__declspec(dllimport) void* __stdcall LoadLibraryA(const char*);
__declspec(dllimport) void* __stdcall GetProcAddress(void*, const char*);
__declspec(dllimport) void __stdcall ExitProcess(u32);
__declspec(dllimport) u32 __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, u32, u32, void*, u32, u32, HANDLE);
__declspec(dllimport) u32 __stdcall GetFileSize(HANDLE, u32*);
__declspec(dllimport) int __stdcall ReadFile(HANDLE, void*, u32, u32*, void*);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) void* __stdcall HeapAlloc(void*, u32, u64);
__declspec(dllimport) void* __stdcall GetProcessHeap(void);
__declspec(dllimport) u16* __stdcall GetCommandLineW(void);

static void print(HANDLE out, const char* s) {
    u32 n = 0; while (s[n]) n++;
    u32 w;
    WriteFile(out, s, n, &w, 0);
}
static void nl(HANDLE out) { print(out, "\r\n"); }
static void printnum(HANDLE out, u64 v) {
    char buf[24]; int i = 23; buf[i] = 0;
    if (!v) { print(out, "0"); return; }
    while (v) { buf[--i] = '0' + (v % 10); v /= 10; }
    print(out, buf + i);
}

static u32 rva2off(u8* pe, u32 rva, u32 peoff) {
    u32 coff = peoff + 4;
    u16 nsec = *(u16*)(pe + coff + 2);
    u16 optsz = *(u16*)(pe + coff + 16);
    u8* sec = pe + coff + 20 + optsz;
    for (int i = 0; i < nsec; i++) {
        u32 vsize = *(u32*)(sec + i * 40 + 8);
        u32 vaddr = *(u32*)(sec + i * 40 + 12);
        u32 rsize = *(u32*)(sec + i * 40 + 16);
        u32 roff = *(u32*)(sec + i * 40 + 20);
        u32 span = vsize > rsize ? vsize : rsize;
        if (rva >= vaddr && rva < vaddr + span) return roff + (rva - vaddr);
    }
    return 0;
}

static u8* g_buf; static u32 g_peoff; static int g_plus;
static HANDLE g_out;
static int fails, oks;
static char g_dirbuf[520];

static void resolve_thunks(u8* thunk, void* h, const char* tag) {
    int idx = 0;
    while (1) {
        u64 val;
        if (g_plus) val = *(u64*)thunk;
        else val = *(u32*)thunk;
        if (!val) break;
        if (g_plus ? (val >> 63) : (val >> 31)) {
            u32 ord = (u32)(val & 0xffff);
            void* fp = GetProcAddress(h, (const char*)(u64)ord);
            if (!fp) { print(g_out, "  FAIL ord"); printnum(g_out, ord); print(g_out, " in "); print(g_out, tag); nl(g_out); fails++; }
            else oks++;
        } else {
            u32 hn = rva2off(g_buf, (u32)val, g_peoff);
            char* fname = (char*)(g_buf + hn + 2);
            void* fp = GetProcAddress(h, fname);
            if (!fp) { print(g_out, "  FAIL "); print(g_out, tag); print(g_out, "!"); print(g_out, fname); nl(g_out); fails++; }
            else oks++;
        }
        thunk += g_plus ? 8 : 4;
        if (++idx > 4000) break;
    }
}

static void* load_mod(const char* dllname) {
    char full[520];
    int fi = 0;
    for (int i = 0; g_dirbuf[i] && fi < 500; i++) full[fi++] = g_dirbuf[i];
    for (int i = 0; dllname[i] && fi < 510; i++) full[fi++] = dllname[i];
    full[fi] = 0;
    void* h = LoadLibraryA(full);
    if (!h) h = LoadLibraryA(dllname);
    return h;
}

int mainCRTStartup(void) {
    g_out = GetStdHandle((u32)-11);
    u16* cmd = GetCommandLineW();
    u16* p = cmd;
    while (*p == L' ') p++;
    if (*p == L'"') { p++; while (*p && *p != L'"') p++; if (*p) p++; }
    else { while (*p && *p != L' ') p++; }
    while (*p == L' ') p++;
    char path[520];
    int pi = 0;
    u16* q = p;
    int quoted = 0;
    if (*q == L'"') { q++; quoted = 1; }
    while (*q && pi < 500) {
        if (quoted && *q == L'"') break;
        if (!quoted && *q == L' ') break;
        path[pi++] = (char)*q++;
    }
    path[pi] = 0;
    if (!pi) { print(g_out, "usage: minload target\r\n"); ExitProcess(9); }
    print(g_out, "target: "); print(g_out, path); nl(g_out);

    HANDLE hf = CreateFileA(path, 0x80000000, 1, 0, 3, 0x80, 0);
    if (hf == (HANDLE)-1) { print(g_out, "open fail\r\n"); ExitProcess(2); }
    u32 sz = GetFileSize(hf, 0);
    u8* buf = HeapAlloc(GetProcessHeap(), 0, sz);
    g_buf = buf;
    u32 rd = 0;
    ReadFile(hf, buf, sz, &rd, 0);
    CloseHandle(hf);
    if (rd != sz) { print(g_out, "read fail\r\n"); ExitProcess(2); }

    if (buf[0] != 'M' || buf[1] != 'Z') { print(g_out, "not mz\r\n"); ExitProcess(3); }
    u32 peoff = *(u32*)(buf + 0x3c);
    g_peoff = peoff;
    u32 coff = peoff + 4;
    u8* opt = buf + coff + 20;
    u16 magic = *(u16*)opt;
    g_plus = (magic == 0x20b);
    u32 ddoff = g_plus ? 112 : 96;
    u32 imp_rva = *(u32*)(opt + ddoff + 8);
    if (!imp_rva) { print(g_out, "no imports\r\n"); ExitProcess(0); }
    u32 ioff = rva2off(buf, imp_rva, peoff);
    if (!ioff) { print(g_out, "rva2off fail\r\n"); ExitProcess(4); }

    int lastslash = -1;
    for (int i = 0; path[i]; i++) if (path[i] == '\\' || path[i] == '/') lastslash = i;
    int di = 0;
    for (int i = 0; i <= lastslash && lastslash >= 0; i++) g_dirbuf[di++] = path[i];
    g_dirbuf[di] = 0;

    u8* desc = buf + ioff;
    while (1) {
        u32 ilt = *(u32*)(desc);
        u32 name = *(u32*)(desc + 12);
        u32 iat = *(u32*)(desc + 16);
        if (!ilt && !name && !iat) break;
        u32 noff = rva2off(buf, name, peoff);
        char* dllname = (char*)(buf + noff);
        print(g_out, "module "); print(g_out, dllname);
        void* h = load_mod(dllname);
        if (!h) {
            print(g_out, " LOADFAIL err="); printnum(g_out, GetLastError()); nl(g_out);
            fails++;
            desc += 20;
            continue;
        }
        print(g_out, " ok\r\n");
        u32 trva = ilt ? ilt : iat;
        u32 toff = rva2off(buf, trva, peoff);
        resolve_thunks(buf + toff, h, dllname);
        desc += 20;
    }

    // delay imports (dir 13)
    u32 dly_rva = *(u32*)(opt + ddoff + 104);
    if (dly_rva) {
        u32 doff = rva2off(buf, dly_rva, peoff);
        u8* dd = buf + doff;
        print(g_out, "--- delay imports ---\r\n");
        int guard = 0;
        while (guard++ < 60) {
            u32 name = *(u32*)(dd + 4);
            u32 diat = *(u32*)(dd + 12);
            u32 dint = *(u32*)(dd + 16);
            if (!name) break;
            u32 noff2 = rva2off(buf, name, peoff);
            char* dllname2 = (char*)(buf + noff2);
            print(g_out, "dmodule "); print(g_out, dllname2);
            void* h2 = load_mod(dllname2);
            if (!h2) {
                print(g_out, " LOADFAIL err="); printnum(g_out, GetLastError()); nl(g_out);
                fails++;
                dd += 32;
                continue;
            }
            print(g_out, " ok\r\n");
            u32 trva2 = dint ? dint : diat;
            if (!trva2) { dd += 32; continue; }
            u32 toff2 = rva2off(buf, trva2, peoff);
            resolve_thunks(buf + toff2, h2, dllname2);
            dd += 32;
        }
    }

    print(g_out, "RESULT oks="); printnum(g_out, oks);
    print(g_out, " fails="); printnum(g_out, fails);
    nl(g_out);
    ExitProcess(0);
    return 0;
}
