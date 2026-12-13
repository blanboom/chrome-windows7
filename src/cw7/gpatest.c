// freestanding GetProcAddress probe - names compiled in, prints to stdout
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

static void print(HANDLE out, const char* s) {
    u32 n = 0; while (s[n]) n++;
    u32 w;
    WriteFile(out, s, n, &w, 0);
}

// EDIT: names to probe
static const char* NAMES[] = {
    "CreateRemoteThreadEx",
    "DeleteProcThreadAttributeList",
    "GetLogicalProcessorInformationEx",
    "InitializeProcThreadAttributeList",
    "OpenProcessToken",
    "OpenThreadToken",
    "SetThreadToken",
    "SetWaitableTimerEx",
    "UpdateProcThreadAttribute",
    0
};

int mainCRTStartup(void) {
    HANDLE out = GetStdHandle((u32)-11);
    void* h = LoadLibraryA("kernel32.dll");
    print(out, "k32=");
    print(out, h ? "ok" : "null");
    print(out, "\r\n");
    for (int i = 0; NAMES[i]; i++) {
        void* p = GetProcAddress(h, NAMES[i]);
        print(out, NAMES[i]);
        print(out, p ? " OK\r\n" : " FAIL\r\n");
    }
    ExitProcess(0);
    return 0;
}
