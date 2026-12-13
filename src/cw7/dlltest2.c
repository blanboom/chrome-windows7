/* freestanding dll load tester - no crt */
typedef unsigned long DWORD;
typedef void* HANDLE;
typedef void* HMODULE;
typedef int BOOL;

__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char*);
__declspec(dllimport) BOOL __stdcall FreeLibrary(HMODULE);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) int __stdcall GetCommandLineA(void);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);

static void wout(HANDLE h, const char* s) {
    DWORD n = 0, w;
    while (s[n]) n++;
    WriteFile(h, s, n, &w, 0);
}

static void wnum(HANDLE h, DWORD v) {
    char b[16]; int i = 15; b[i] = 0;
    if (!v) { wout(h, "0"); return; }
    char tmp[16]; int t = 0;
    while (v) { tmp[t++] = '0' + (v % 10); v /= 10; }
    while (t) b[--i] = tmp[--t];
    wout(h, &b[i]);
}

int _tls_index = 0;
/* dlltest2.exe out.txt dll1 dll2 ... ; results appended to out.txt */
void mainCRTStartup(void) {
    char* cmd = (char*)GetCommandLineA();
    /* skip exe name (quoted or not) */
    if (*cmd == '\"') {
        cmd++;
        while (*cmd && *cmd != '\"') cmd++;
        if (*cmd) cmd++;
    } else {
        while (*cmd && *cmd != ' ') cmd++;
    }
    /* first arg = output file */
    while (*cmd == ' ') cmd++;
    char outf[260]; int oi = 0;
    while (*cmd && *cmd != ' ' && oi < 250) outf[oi++] = *cmd++;
    outf[oi] = 0;
    HANDLE out = CreateFileA(outf, 0x40000000, 0, 0, 2, 0x80, 0);
    if (out == (HANDLE)-1) ExitProcess(2);
    while (*cmd) {
        while (*cmd == ' ') cmd++;
        if (!*cmd) break;
        char path[520]; int pi = 0;
        int quoted = 0;
        if (*cmd == '\"') { quoted = 1; cmd++; }
        while (*cmd && pi < 500) {
            if (quoted && *cmd == '\"') { cmd++; break; }
            if (!quoted && *cmd == ' ') break;
            path[pi++] = *cmd++;
        }
        path[pi] = 0;
        if (!pi) break;
        HMODULE h = LoadLibraryA(path);
        if (h) {
            wout(out, "OK   ");
            FreeLibrary(h);
        } else {
            wout(out, "FAIL ");
        }
        wout(out, path);
        if (!h) { wout(out, " err="); wnum(out, GetLastError()); }
        wout(out, "\r\n");
    }
    DWORD junk = 0;
    WriteFile(out, "done\r\n", 6, &junk, 0);
    ExitProcess(0);
}
