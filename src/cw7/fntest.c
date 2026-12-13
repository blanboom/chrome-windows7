/* freestanding GetProcAddress forwarder-chain probe
   usage: fntest.exe out.txt dllpath listfile
   listfile: one function name per line; writes only FAIL lines + done */
typedef unsigned long DWORD;
typedef void* HANDLE;
typedef void* HMODULE;
typedef int BOOL;

__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char*);
__declspec(dllimport) void* __stdcall GetProcAddress(HMODULE, const char*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE, void*, DWORD, DWORD*, void*);
__declspec(dllimport) char* __stdcall GetCommandLineA(void);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);

int _tls_index = 0;

static void wout(HANDLE h, const char* s) {
    DWORD n = 0, w;
    while (s[n]) n++;
    WriteFile(h, s, n, &w, 0);
}

static char* token(char* cmd, char* out, int max) {
    while (*cmd == ' ') cmd++;
    int q = 0, i = 0;
    if (*cmd == '\"') { q = 1; cmd++; }
    while (*cmd && i < max - 1) {
        if (q && *cmd == '\"') { cmd++; break; }
        if (!q && *cmd == ' ') break;
        out[i++] = *cmd++;
    }
    out[i] = 0;
    return cmd;
}

void mainCRTStartup(void) {
    char* cmd = (char*)GetCommandLineA();
    char exe[4], outf[260], dll[260], lf[260];
    cmd = token(cmd, exe, 4);
    cmd = token(cmd, outf, 260);
    cmd = token(cmd, dll, 260);
    cmd = token(cmd, lf, 260);
    HANDLE out = CreateFileA(outf, 0x40000000, 0, 0, 2, 0x80, 0);
    if (out == (HANDLE)-1) ExitProcess(2);
    HMODULE h = LoadLibraryA(dll);
    if (!h) { wout(out, "dll load fail\r\n"); ExitProcess(1); }
    HANDLE hf = CreateFileA(lf, 0x80000000, 1, 0, 3, 0x80, 0);
    if (hf == (HANDLE)-1) { wout(out, "listfile open fail\r\n"); ExitProcess(3); }
    static char buf[65536];
    DWORD total = 0, got;
    while (total < 60000) {
        if (!ReadFile(hf, buf + total, 60000 - total, &got, 0) || !got) break;
        total += got;
    }
    buf[total] = 0;
    char* p2 = buf;
    while (*p2) {
        char fn[200]; int fi = 0;
        while (*p2 && *p2 != '\r' && *p2 != '\n' && fi < 190) fn[fi++] = *p2++;
        fn[fi] = 0;
        while (*p2 == '\r' || *p2 == '\n') p2++;
        if (!fi) continue;
        void* p = GetProcAddress(h, fn);
        wout(out, p ? "OK   " : "FAIL ");
        wout(out, fn);
        wout(out, "\r\n");
    }
    wout(out, "done\r\n");
    ExitProcess(0);
}
