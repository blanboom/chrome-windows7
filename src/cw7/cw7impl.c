/* cw7impl.c - implementations of Win8+ APIs missing on Windows 7.
   Linked into each w7*.dll proxy; the per-dll .def decides which are exported. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
static int cw7_on_win7(void);
#include <winternl.h>
#include <bcrypt.h>
#include <string.h>

#pragma comment(lib, "bcrypt")

#ifndef ERROR_NOT_FOUND_LARGE
#define ERROR_NOT_FOUND_LARGE 1168L
#endif

/* cw7 local libc helpers: the proxy DLLs are linked -nostdlib. */
void *memset(void *dst, int c, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    volatile const unsigned char *s = (volatile const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dst;
}
char *strchr(const char *s, int c) {
    while (*s) {
        if (*s == (char)c) return (char *)s;
        ++s;
    }
    return c ? NULL : (char *)s;
}

int _tls_index = 0;
/* ------- WebNN default-enable memory patcher -------
   Chromium compiles WebMachineLearningNeuralNetwork disabled-by-default, yet
   the full pipeline works on Win7 (ORT fails without WinAppRuntime and
   Chromium falls back to the portable LiteRT/TFLite backend - numerically
   verified end-to-end on Win7). Command-line feature flags are not acceptable
   here: Chrome must keep its stock invocation. Instead flip the Feature
   object's default state in memory. chrome.dll keeps a {name-string,
   feature-object} pair table in .rdata; the object layout begins with
   {const char* name; int default_state}. The object is zero-initialized in
   the image and filled by dynamic initialization, so the scan validates the
   name field before writing. This proxy loads into every chrome process, so
   browser, GPU and renderer processes all get the same default state - no
   command-line propagation needed. */

static int cw7_debug_enabled_early(void) {
    static int v = -1;
    if (v < 0) {
        char b[8];
        DWORD n = GetEnvironmentVariableA("CW7_DEBUG", b, sizeof(b));
        v = (n > 0 && b[0] == '1') ? 1 : 0;
    }
    return v;
}

static void cw7_dbg_log(const char *tag, ULONG_PTR a, ULONG_PTR b) {
    if (!cw7_debug_enabled_early())
        return;
    HANDLE f = CreateFileA("C:\\w7k32-patch.log", GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE)
        return;
    SetFilePointer(f, 0, 0, FILE_END);
    char buf[128];
    int n = 0;
    const char *hexd = "0123456789abcdef";
    while (tag[n]) { buf[n] = tag[n]; ++n; }
    buf[n++] = ' ';
    for (int i = 60; i >= 0; i -= 4) buf[n++] = hexd[(a >> i) & 15];
    buf[n++] = ' ';
    for (int i = 60; i >= 0; i -= 4) buf[n++] = hexd[(b >> i) & 15];
    buf[n++] = '\r'; buf[n++] = '\n';
    DWORD w;
    WriteFile(f, buf, n, &w, 0);
    CloseHandle(f);
}
static int cw7_scan_patch_webnn(const unsigned char *base, SIZE_T size) {
    static const char needle[] = "WebMachineLearningNeuralNetwork";
    const SIZE_T nlen = sizeof(needle) - 1;
    int patched = 0;
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char *addr = (unsigned char *)base;
    unsigned char *end = base + size;
    const unsigned char *strs[8];
    int nstr = 0;
    /* pass 1: locate ALL copies of the feature name string - the binary
       contains more than one Feature object under this name. */
    while (addr < end && nstr < 8) {
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi))
            break;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS &&
            !(mbi.Protect & PAGE_GUARD)) {
            const unsigned char *p = (const unsigned char *)mbi.BaseAddress;
            SIZE_T n = mbi.RegionSize;
            for (SIZE_T i = 0; i + nlen <= n; ++i) {
                if (p[i] == 'W') {
                    SIZE_T k = 0;
                    while (k < nlen && p[i + k] == (unsigned char)needle[k])
                        ++k;
                    if (k == nlen) {
                        int dup = 0;
                        for (int d = 0; d < nstr; ++d)
                            if (strs[d] == p + i)
                                dup = 1;
                        if (!dup) {
                            strs[nstr++] = p + i;
                            cw7_dbg_log("STR   ", (ULONG_PTR)(p + i), nstr);
                        }
                    }
                }
            }
        }
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    if (!nstr) {
        cw7_dbg_log("NOSTR ", 0, 0);
        return 0;
    }
    /* pass 2: the Feature object IS the 16-byte struct whose first qword is
       the name pointer: {const char* name; void* tagged_state}. tagged_state
       points into the shared FeatureStateStorage at an offset equal to the
       feature's default state (0 here since WebNN is disabled-by-default),
       so it is already the exact cache word address. Write the packed cache:
       bit24 = resolved-enabled, bit25 = explicit-override, low16 = caching
       context 1 (the main FeatureList context). The explicit-override bit is
       what content/child/runtime_features.cc requires to propagate the state
       into the Blink runtime feature (kSetOnlyIfOverridden), so this single
       write covers navigator.ml exposure, the browser service binding and
       the GPU-process feature status at once. */
    addr = (unsigned char *)base;
    while (addr < end) {
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi))
            break;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) != PAGE_NOACCESS &&
            !(mbi.Protect & PAGE_GUARD)) {
            unsigned char *p = (unsigned char *)mbi.BaseAddress;
            SIZE_T n = mbi.RegionSize;
            for (SIZE_T i = 0; i + 16 <= n; i += 8) {
                const unsigned char *hitname =
                    *(const unsigned char **)(p + i);
                int isname = 0;
                for (int d = 0; d < nstr; ++d)
                    if (hitname == strs[d])
                        isname = 1;
                if (isname) {
                    unsigned char *tagged = *(unsigned char **)(p + i + 8);
                    cw7_dbg_log("OBJ   ", (ULONG_PTR)(p + i), (ULONG_PTR)tagged);
                    unsigned char *storage =
                        (unsigned char *)((ULONG_PTR)tagged & ~(ULONG_PTR)3);
                    MEMORY_BASIC_INFORMATION smbi;
                    if (!tagged)
                        continue;
                    if (VirtualQuery(storage, &smbi, sizeof(smbi)) != sizeof(smbi))
                        continue;
                    if (smbi.State != MEM_COMMIT)
                        continue;
                    volatile ULONG_PTR *tagp =
                        (volatile ULONG_PTR *)(p + i + 8);
                    if ((*tagp & 3) != 1) {
                        DWORD tp;
                        if (VirtualProtect(p + i + 8, 8, PAGE_READWRITE, &tp)) {
                            *tagp = ((*tagp) | 1);
                            VirtualProtect(p + i + 8, 8, tp, &tp);
                        } else {
                            *tagp = ((*tagp) | 1);
                        }
                    }
                    volatile unsigned *cache = (volatile unsigned *)storage;
                    unsigned cur = *cache;
                    unsigned ctx = cur & 0xFFFFu;
                    unsigned want = (cur | (3u << 24));
                    if (!ctx)
                        want |= 1u;
                    if (cur != want) {
                        DWORD oldprot;
                        if (VirtualProtect(storage, 4, PAGE_READWRITE, &oldprot)) {
                            *cache = want;
                            VirtualProtect(storage, 4, oldprot, &oldprot);
                        } else {
                            *cache = want;
                        }
                        cw7_dbg_log("WROTE ", (ULONG_PTR)storage, *cache);
                    }
                    ++patched;
                }
            }
        }
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    return patched;
}

static DWORD WINAPI cw7_webnn_patch_thread(void *unused) {
    (void)unused;
    HMODULE chrome = 0;
    /* poll at 1ms: chrome.dll mapping, its static init and ChromeMain's
       FeatureList init all complete within tens of ms - coarse polling
       sleeps straight through the patch window. */
    for (int tries = 0; tries < 60000 && !chrome; ++tries) {
        chrome = GetModuleHandleW(L"chrome.dll");
        if (!chrome)
            Sleep(1);
    }
    if (!chrome)
        return 0;
    /* image size straight from the PE header; no psapi on win7. */
    const unsigned char *base = (const unsigned char *)chrome;
    /* image header pages are always committed for a loaded module */
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;
    const IMAGE_NT_HEADERS64 *nt =
        (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    /* Bound the scan to .rdata + .data: the Feature objects and their name
       strings live there; skipping .text cuts the scan from ~300MB to ~40MB
       which matters in renderers where blink init happens quickly. */
    const IMAGE_SECTION_HEADER *sec =
        (const IMAGE_SECTION_HEADER *)((const unsigned char *)nt +
                                       sizeof(IMAGE_NT_HEADERS64));
    const unsigned char *lo = 0, *hi = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char sn[9] = {0};
        memcpy(sn, sec[i].Name, 8);
        if (!strcmp(sn, ".rdata") || !strcmp(sn, ".data") ||
            !strcmp(sn, ".rodata")) {
            const unsigned char *s = base + sec[i].VirtualAddress;
            const unsigned char *e = s + sec[i].Misc.VirtualSize;
            if (!lo || s < lo)
                lo = s;
            if (!hi || e > hi)
                hi = e;
        }
    }
    if (!lo || !hi || hi <= lo)
        return 0;
    /* Fast path for the shipped build: chrome.dll 159.0.8154.113 keeps the
       feature name at rva 0x10c08cd0 and the Feature object at rva
       0x10c08cf0. Validate the layout signature before trusting it; any
       mismatch falls back to the full scan so other versions still work. */
    static const char needle2[] = "WebMachineLearningNeuralNetwork";
    const unsigned char *fstr = base + 0x10c08cd0;
    const unsigned char *fobj = base + 0x10c08cf0;
    int fast_ok = 1;
    int bad_i = -1;
    for (int i = 0; i < (int)(sizeof(needle2) - 1); ++i)
        if (fstr[i] != (unsigned char)needle2[i]) {
            fast_ok = 0;
            bad_i = i;
            break;
        }
    cw7_dbg_log("FSIG  ", (ULONG_PTR)fstr, (ULONG_PTR)(bad_i >= 0 ? fstr[bad_i] : 0xFF));
    if (fast_ok && *(const unsigned char **)fobj != fstr) {
        cw7_dbg_log("FOBJX ", (ULONG_PTR)fobj, *(const ULONG_PTR *)fobj);
        fast_ok = 0;
    }
    if (fast_ok) {
        unsigned char *storage =
            (unsigned char *)((ULONG_PTR)(*(unsigned char **)(fobj + 8)) &
                              ~(ULONG_PTR)3);
        /* reapply for the whole startup window: FeatureList may resolve and
           rewrite the cache at first access, so preserve whatever caching
           context it stamps (low 16 bits) and only force the state bits. */
        for (int round = 0; round < 400; ++round) {
            DWORD oldprot;
            /* also retag the Feature's default state: tagged_state points
               into the state storage AT OFFSET = default state, so OR-ing
               the low bit makes GetDefaultState() report enabled - this
               covers readers that run before FeatureList registers. */
            volatile ULONG_PTR *tagp = (volatile ULONG_PTR *)(fobj + 8);
            if ((*tagp & 3) != 1) {
                DWORD tp;
                if (VirtualProtect(fobj + 8, 8, PAGE_READWRITE, &tp)) {
                    *tagp = ((*tagp) | 1);
                    VirtualProtect(fobj + 8, 8, tp, &tp);
                } else {
                    *tagp = ((*tagp) | 1);
                }
            }
            volatile unsigned *cache = (volatile unsigned *)storage;
            unsigned cur = *cache;
            unsigned ctx = cur & 0xFFFFu;
            unsigned want = (cur | (3u << 24));
            if (!ctx)
                want |= 1u;
            if (cur != want) {
                if (VirtualProtect(storage, 4, PAGE_READWRITE, &oldprot)) {
                    *cache = want;
                    VirtualProtect(storage, 4, oldprot, &oldprot);
                } else {
                    *cache = want;
                }
                cw7_dbg_log("FASTW", (ULONG_PTR)storage, *cache);
            }
            Sleep(1); /* tight reapply: the one-shot gpu status read must
                          not slip between a re-resolve and our rewrite */
        }
    }
    /* Always run the generic scan too (including after a fast-path hit):
       the binary holds a second identically-named Feature object (mojom and
       mojom-blink generated copies) and different call sites reference
       different objects. */
    for (int round = 0; round < 100; ++round) {
        cw7_scan_patch_webnn(lo, (SIZE_T)(hi - lo));
        Sleep(50);
    }
    return 0;
}

#ifdef CW7_PRELOAD_SHIMS
/* Sandboxed renderers cannot open new files under the install tree once the
   sandbox locks down, so every shim a delay-load might resolve by name must
   already be mapped in-process: the loader then satisfies LoadLibrary from
   the loaded-module list without touching disk. w7k32 is the proxy kernel32
   imported by every chrome process at startup, long before lockdown, so this
   is the one place that covers browser, GPU, renderer and utility processes
   alike. Loading the shims here replaces mirroring them into System32. */
static void cw7_preload_shims(void) {
    wchar_t dir[MAX_PATH];
    HMODULE self = 0;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)&cw7_preload_shims, &self))
        return;
    DWORD n = GetModuleFileNameW(self, dir, MAX_PATH);
    if (!n || n >= MAX_PATH)
        return;
    wchar_t *slash = dir + n;
    while (slash > dir && slash[-1] != L'\\')
        --slash;
    *slash = 0;
    static const wchar_t *fixed[] = {
        L"bcryptprimitives.dll", L"bprorig.dll", L"dcomp.dll", L"d3d12.dll",
    };
    for (int i = 0; i < 4; ++i) {
        wchar_t path[MAX_PATH];
        lstrcpyW(path, dir);
        lstrcatW(path, L"\\");
        lstrcatW(path, fixed[i]);
        LoadLibraryW(path); /* absence or failure is fine: nothing needed it */
    }
    /* Two scans: chrome's own w7* shims, and the apiset-named copies that
       third-party binaries loaded at runtime (gpu-mesh vulkan ICD, dawn
       internals) import by their original contract names. */
    static const wchar_t *patterns[] = { L"\\w7*.dll", L"\\api-ms-win-*.dll" };
    for (int pi = 0; pi < 2; ++pi) {
        wchar_t pat[MAX_PATH];
        lstrcpyW(pat, dir);
        lstrcatW(pat, patterns[pi]);
        WIN32_FIND_DATAW fd;
        HANDLE scan = FindFirstFileW(pat, &fd);
        if (scan == INVALID_HANDLE_VALUE)
            continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            wchar_t path[MAX_PATH];
            lstrcpyW(path, dir);
            lstrcatW(path, L"\\");
            lstrcatW(path, fd.cFileName);
            LoadLibraryW(path);
        } while (FindNextFileW(scan, &fd));
        FindClose(scan);
    }
}
#endif

BOOL WINAPI DllMainCRTStartup(void *h, unsigned long reason, void *r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
#ifdef CW7_PRELOAD_SHIMS
        cw7_preload_shims();
        /* The memory scan is process-global, so a single thread in w7k32
           (the shim guaranteed to load in every chrome process) suffices.
           Running it in every cw7impl-based dll would multiply the scan
           cost by the preload count in each renderer. */
        HANDLE t = CreateThread(0, 0, cw7_webnn_patch_thread, 0, 0, 0);
        if (t)
            CloseHandle(t);
#endif
    }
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
    /* Win7's RtlInitializeCriticalSectionEx only accepts
       RTL_CRITICAL_SECTION_NO_DEBUG_INFO (0x01000000). The Win8.1+ flags
       0x02000000/0x04000000 (static init / force debug info) are rejected
       with STATUS_INVALID_PARAMETER, so strip everything else. */
    Flags &= 0x01000000u;
    if (rtl != (rtlfn)-1) {
        NTSTATUS st = rtl(lpCriticalSection, dwSpinCount, Flags);
        if (st >= 0) return TRUE;
        typedef ULONG (WINAPI *errfn)(NTSTATUS);
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        errfn cv = nt ? (errfn)GetProcAddress(nt, "RtlNtStatusToDosError") : 0;
        SetLastError(cv ? cv(st) : 87L /* ERROR_INVALID_PARAMETER */);
        return FALSE;
    }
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
    typedef BOOL (WINAPI *SetDirs)(DWORD);
    SetDirs set_dirs = (SetDirs)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                              "SetDefaultDllDirectories");
    if (set_dirs) {
        /* chrome strips its own install dir from the dll search path by
           passing USER_DIRS|SYSTEM32 only. On Win7 the w7* shims live in
           the install dir, so delay-loads break once that dir is dropped
           (the System32 mirror was merely masking this). Re-include the
           application dir while keeping working-directory hijacking blocked. */
        if (cw7_on_win7() &&
            (flags & (LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32)) &&
            !(flags & LOAD_LIBRARY_SEARCH_APPLICATION_DIR))
            flags |= LOAD_LIBRARY_SEARCH_APPLICATION_DIR;
        return set_dirs(flags);
    }
    return TRUE;
}

/* Before KB2533623, Win7 rejects the LOAD_LIBRARY_SEARCH_* flags used by
   Skia, Media Foundation and Dawn (DynamicLib::OpenSystemLibrary loads
   dxgi.dll/d3d11.dll with LOAD_LIBRARY_SEARCH_SYSTEM32 and fails with
   ERROR_INVALID_PARAMETER). Fall back to the legacy loader, which still
   searches the application directory - required so application-local
   override dlls (e.g. DXVK) win - and then System32. */
static BOOL cw7_has_path_sep(const WCHAR *s) {
    while (*s) {
        if (*s == L'\\' || *s == L'/')
            return TRUE;
        ++s;
    }
    return FALSE;
}

HMODULE WINAPI cw7_LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) {
    /* Dawn's d3d PlatformFunctions loads dxgi.dll/d3d11.dll with
       LOAD_LIBRARY_SEARCH_SYSTEM32, which both fails outright on Win7 without
       KB2533623 and - even where the KB exists - always resolves the Win7
       system copy, which lacks CreateDXGIFactory2/DXGIGetDebugInterface1
       (Win8+). When the application directory carries override copies (the
       DXVK chain), prefer them; stock installs ship no such files, so the
       system path is unchanged there. */
    if (name && !file && cw7_on_win7() &&
        (flags == LOAD_LIBRARY_SEARCH_SYSTEM32 || flags == LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) &&
        !cw7_has_path_sep(name)) {
        if (!lstrcmpiW(name, L"dxgi.dll") || !lstrcmpiW(name, L"d3d11.dll") ||
            !lstrcmpiW(name, L"d3d12.dll")) {
            WCHAR path[MAX_PATH];
            DWORD len = GetModuleFileNameW(NULL, path, MAX_PATH);
            while (len && path[len] != L'\\')
                --len;
            path[len + 1] = L'\0';
            if (len + 1 + lstrlenW(name) < MAX_PATH) {
                lstrcpyW(path + len + 1, name);
                if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
                    HMODULE override_module =
                        LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
                    if (override_module)
                        return override_module;
                }
            }
        }
    }

    HMODULE module = LoadLibraryExW(name, file, flags);
    if (module || GetLastError() != ERROR_INVALID_PARAMETER || !name || file ||
        (flags != LOAD_LIBRARY_SEARCH_SYSTEM32 && flags != LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) ||
        !cw7_on_win7())
        return module;

    return LoadLibraryW(name);
}

/* LoadLibraryExA is the ANSI counterpart used by Dawn's DynamicLib.  Win7
   without KB2533623 rejects the safe-search flags; fall back to the legacy
   loader instead of failing the load outright. */
HMODULE WINAPI cw7_LoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags) {
    HMODULE module = LoadLibraryExA(name, file, flags);
    if (module || GetLastError() != ERROR_INVALID_PARAMETER || !name || file ||
        (flags != LOAD_LIBRARY_SEARCH_SYSTEM32 && flags != LOAD_LIBRARY_SEARCH_DEFAULT_DIRS &&
         flags != (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)) ||
        !cw7_on_win7())
        return module;
    if (strchr(name, '\\') || strchr(name, '/'))
        return LoadLibraryExA(name, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    return LoadLibraryA(name);
}

BOOL WINAPI cw7_SetProcessInformation(HANDLE h, int cls, LPVOID info, DWORD size) {
    (void)h; (void)cls; (void)info; (void)size;
    return TRUE;
}

BOOL WINAPI cw7_SetProcessMitigationPolicy(int policy, PVOID buffer, SIZE_T len) {
    (void)policy; (void)buffer; (void)len;
    return TRUE;
}

BOOL WINAPI cw7_SetThreadStackGuarantee(PULONG guarantee) {
    if (guarantee) *guarantee = 0;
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

/* Debug traces are opt-in: CW7_DEBUG=1 in the environment enables them.
   Default-off keeps customer machines free of C:/w7logs writes. */
static int cw7_debug_enabled(void){
    static int v=-1;
    if(v<0){
        char b[8];
        DWORD n=GetEnvironmentVariableA("CW7_DEBUG",b,sizeof(b));
        v=(n>0&&b[0]=='1')?1:0;
    }
    return v;
}

static void cplog(const char* tag,LPCWSTR app,LPWSTR cmd,DWORD flags,BOOL ok,DWORD err);
static void cpnum(const char* tag,ULONG_PTR v1,ULONG_PTR v2){
    DWORD e_=GetLastError();
    if(!cw7_debug_enabled())return;
    HANDLE hf=CreateFileA("C:/w7logs/cp-log.txt",0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1){SetLastError(e_);return;}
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
    SetLastError(e_);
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

#ifdef CW7_USER32
#include <commctrl.h>

/* Chrome computes its own caption and inset before DefWindowProc. Adjust the
   final client rectangle, preserving the caption and maximized work area. */
static LRESULT CALLBACK cw7_frame(HWND window, UINT message, WPARAM wp, LPARAM lp,
                                  UINT_PTR id, DWORD_PTR data) {
    if (message == WM_NCDESTROY)
        RemoveWindowSubclass(window, cw7_frame, id);
    if (message != WM_NCCALCSIZE || IsZoomed(window) || IsIconic(window))
        return DefSubclassProc(window, message, wp, lp);

    RECT *client = (RECT *)lp;
    RECT outer = *client;
    DefSubclassProc(window, message, wp, lp);
    client->left = outer.left;
    client->right = outer.right;
    client->bottom = outer.bottom;
    return 0;
}

HWND WINAPI cw7_CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style,
                               int x, int y, int width, int height, HWND parent,
                               HMENU menu, HINSTANCE instance, LPVOID param) {
    HWND window = CreateWindowExW(ex, cls, title, style, x, y, width, height,
                                  parent, menu, instance, param);
    WCHAR name[64];
    if (window && cw7_on_win7() && !(style & WS_CHILD) && (style & WS_THICKFRAME) &&
        GetClassNameW(window, name, 64) && !lstrcmpW(name, L"Chrome_WidgetWin_1") &&
        SetWindowSubclass(window, cw7_frame, 1, 0)) {
        SetWindowPos(window, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE |
                     SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    return window;
}
#endif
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
    DWORD e_=GetLastError();
    if(!cw7_debug_enabled())return;
    HANDLE hf=CreateFileA("C:/w7logs/cp-log.txt",0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1){SetLastError(e_);return;}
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
    SetLastError(e_);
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
    ExitProcess(code);
}
/* raiseinterception: log full backtrace+params for chrome fatal raises (e0000008) */
void __stdcall cw7_RaiseException(DWORD code,DWORD flags,DWORD nargs,const ULONG_PTR* args){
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
        /* Win7 requires the exact PUBLIC_OBJECT_BASIC_INFORMATION size. */
        ULONG info[14];
        if(nqo(h,0,info,sizeof(info),0)==(LONG)0xC0000008)return TRUE;
    }
    return CloseHandle(h);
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

/* chrome.dll's UA-CH GetPlatformVersion() is binary-patched at build time
   to clamp pre-Win10 enums to the Win10 fallback, so the UA override is no
   longer needed: Chrome produces its native frozen "Windows NT 10.0" UA.
   OnDeviceAiDefaultEnabled is intentionally absent: it triggers a multi-GB
   on-device model download with no DirectML/D3D12 backing on Win7. */
/* --ignore-gpu-blocklist is essential on Win7: Chromium 159's GPU blocklist
   excludes pre-Win10 entirely, so without it the GPU process never even tries
   hardware acceleration - on physical machines with fully working native
   drivers just the same. It is a no-op where nothing is blocklisted. */
static const WCHAR features[] =
    L" --enable-features=NetworkServiceInProcess2 --ignore-gpu-blocklist";
/* In gpu-mesh environments, route ANGLE through its Vulkan backend: the mesh
   ICD presents a remote hardware Vulkan device, and QEMU guests have no
   D3D11 for ANGLE's default backend. Physical Win7 GPU drivers keep their
   native ANGLE/D3D path instead of being forced onto Vulkan. */
static const WCHAR gpu_gl_defaults[] =
    L" --use-gl=angle --use-angle=vulkan"
    L" --enable-unsafe-swiftshader";
/* Mesh environments use Dawn's OpenGLES backend: it renders through ANGLE,
   which the gl defaults already route onto the mesh Vulkan device, so WebGPU
   content ends up hardware-accelerated without needing Dawn's Vulkan backend.
   The swiftshader adapter value is not usable here: it forces the fallback
   (CPU-type) adapter, and the fallback-adapter canvas copy path does not
   composite in practice (verified with both mesh and real SwiftShader). */
static const WCHAR gpu_webgpu_swiftshader_defaults[] =
    L" --use-webgpu-adapter=opengles --enable-unsafe-webgpu";
static const WCHAR gpu_webgpu_plain_defaults[] =
    L" --enable-unsafe-webgpu";

/* On Windows, content WebGPU only searches the D3D12 backend by default, which
   cannot exist on Win7. Physical machines use the same OpenGLES adapter as
   mesh: Dawn's GL backend renders through ANGLE, and ANGLE's own backend
   selection is untouched here, so on native drivers it stays on hardware
   D3D11 while mesh guests ride the injected Vulkan path. This keeps WebGPU
   and WebNN on one validated configuration instead of two divergent ones;
   the previous d3d11 adapter value depended on Dawn's less-tested D3D11
   backend driving the Win7-era native driver directly. */
#define webgpu_d3d11_defaults gpu_webgpu_swiftshader_defaults

static BOOL cw7_gpu_mesh_swiftshader(void) {
    WCHAR value[16];
    DWORD n = GetEnvironmentVariableW(L"VKREMOTE_SPOOF_SWIFTSHADER", value, 16);
    if (n && n < 16 && value[0] != L'0')
        return TRUE;
    /* Test-only override: emulate a physical machine (no gpu-mesh injection)
       while leaving the mesh driver itself operational underneath, which is
       how the D3D11/DXVK stack is validated in the emulator. */
    n = GetEnvironmentVariableW(L"CW7_SIMULATE_REALMACHINE", value, 16);
    if (n && n < 16 && value[0] != L'0')
        return FALSE;
    /* The gpu-mesh driver package records its server endpoint system-wide.
       Processes launched from an existing shell do not reliably inherit a
       machine environment variable, so use the driver configuration itself as
       the signal that the SwiftShader-named remote Vulkan driver is present. */
    return GetFileAttributesW(L"C:\\ProgramData\\vkremote\\server.txt") !=
           INVALID_FILE_ATTRIBUTES;
}

/* Recognize whole switches before the URL/file association separator.
   Avoid loading shell32 while chrome_elf is initializing. */
static BOOL has_switch(const WCHAR *args, const WCHAR *name) {
    while (*args) {
        while (*args == L' ' || *args == L'\t')
            ++args;
        const WCHAR *start = args;
        BOOL quoted = FALSE;
        while (*args && (quoted || (*args != L' ' && *args != L'\t'))) {
            if (*args == L'"')
                quoted = !quoted;
            ++args;
        }
        if (*start == L'"')
            ++start;
        if (start[0] != L'-' || start[1] != L'-')
            continue;
        start += 2;
        if (start == args || *start == L'"')
            break;
        const WCHAR *key = name;
        while (*key && *start == *key) {
            ++start;
            ++key;
        }
        if (*key)
            continue;
        if (start == args || *start == L'=' || *start == L'"')
            return TRUE;
    }
    return FALSE;
}

static WCHAR *browser_args;

static BOOL CALLBACK init_browser_args(PINIT_ONCE once, PVOID parameter, PVOID *result) {
    WCHAR *cmd = GetCommandLineW();
    (void)result;
    browser_args = cmd;
    BOOL child = has_switch(cmd, L"type");

    // Keep Chrome's default user-data directory. App-Bound Encryption is
    // deliberately disabled by Chromium when a custom profile directory is
    // injected, so this compatibility layer must not add one.
    /* Suppress each switch group independently: chrome propagates only some
       switches to child processes, so e.g. the gpu process carries use-angle
       but still needs the WebGPU adapter flags injected locally. Child
       processes get ONLY the WebGPU group: everything else either reaches
       them through chrome's own switch propagation or is browser-only. */
    BOOL mesh = cw7_gpu_mesh_swiftshader();
    const WCHAR *defaults[] = {
        child || has_switch(cmd, L"enable-features") ? L"" : features,
        child || has_switch(cmd, L"use-gl") || has_switch(cmd, L"use-angle")
            ? L""
            : (mesh ? gpu_gl_defaults : L""),
        has_switch(cmd, L"use-webgpu-adapter")
            ? L""
            : (mesh ? gpu_webgpu_swiftshader_defaults
                    : webgpu_d3d11_defaults),
    };
    DWORD total = lstrlenW(cmd) + 1;
    for (unsigned k = 0; k < ARRAYSIZE(defaults); ++k)
        total += lstrlenW(defaults[k]);
    if (total > 32767)
        ExitProcess(ERROR_FILENAME_EXCED_RANGE);

    WCHAR *updated = HeapAlloc(GetProcessHeap(), 0, total * sizeof(WCHAR));
    if (!updated)
        ExitProcess(ERROR_NOT_ENOUGH_MEMORY);
    WCHAR *dest = updated;
    BOOL quoted = FALSE;
    while (*cmd && (quoted || (*cmd != L' ' && *cmd != L'\t'))) {
        if (*cmd == L'"')
            quoted = !quoted;
        *dest++ = *cmd++;
    }
    for (unsigned k = 0; k < ARRAYSIZE(defaults); ++k)
        for (const WCHAR *p = defaults[k]; *p; ++p)
            *dest++ = *p;
    lstrcpyW(dest, cmd);
    browser_args = updated;
    return TRUE;
}

/* Win7 caches GetCommandLineW at process creation. Supply the compatibility
   switches only to browser callers of the application-local kernel proxy. */
LPWSTR WINAPI cw7_GetCommandLineW(void){
    if(!cw7_on_win7() || GetEnvironmentVariableW(L"W7NOINJ",NULL,0))
        return GetCommandLineW();
    static INIT_ONCE once=INIT_ONCE_STATIC_INIT;
    if(!InitOnceExecuteOnce(&once,init_browser_args,NULL,NULL))
        return GetCommandLineW();
    return browser_args ? browser_args : GetCommandLineW();
}

/* Windows 7 drops the DACL on unnamed sections. A name in a fresh,
   unnamed object directory keeps the section private, preserves Chromium's
   empty DACL and needs no write access to the session's named objects. */
static HANDLE cw7_private_section(SECURITY_ATTRIBUTES *sa, DWORD hi, DWORD lo) {
    typedef NTSTATUS (NTAPI *CreateDirectoryFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    typedef NTSTATUS (NTAPI *CreateSectionFn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                               PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef ULONG (NTAPI *StatusToErrorFn)(NTSTATUS);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CreateDirectoryFn create_dir = (CreateDirectoryFn)GetProcAddress(nt, "NtCreateDirectoryObject");
    CreateSectionFn create_section = (CreateSectionFn)GetProcAddress(nt, "NtCreateSection");
    StatusToErrorFn to_error = (StatusToErrorFn)GetProcAddress(nt, "RtlNtStatusToDosError");
    if (!create_dir || !create_section || !to_error) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes)};
    HANDLE directory = NULL, section = NULL;
    const ACCESS_MASK directory_access = 0x0002 | 0x0004; /* traverse and create object */
    NTSTATUS status = create_dir(&directory, directory_access, &attributes);
    if (status >= 0) {
        UNICODE_STRING name = {sizeof(WCHAR), 2 * sizeof(WCHAR), L"S"};
        attributes.RootDirectory = directory;
        attributes.ObjectName = &name;
        attributes.SecurityDescriptor = sa->lpSecurityDescriptor;
        attributes.Attributes = sa->bInheritHandle ? OBJ_INHERIT : 0;
        LARGE_INTEGER size;
        size.LowPart = lo;
        size.HighPart = hi;
        status = create_section(&section, SECTION_ALL_ACCESS, &attributes, &size,
                                PAGE_READWRITE, SEC_COMMIT, NULL);
        CloseHandle(directory);
    }
    SetLastError(status < 0 ? to_error(status) : ERROR_SUCCESS);
    return section;
}

HANDLE WINAPI cw7_CreateFileMappingW(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD protect,
                                    DWORD hi, DWORD lo, LPCWSTR name) {
    if (cw7_on_win7()) {
        if (file == INVALID_HANDLE_VALUE && !name && sa && sa->lpSecurityDescriptor &&
            protect == PAGE_READWRITE)
            return cw7_private_section(sa, hi, lo);
        if ((protect & 0x11000000) == 0x11000000)
            protect &= ~0x10000000;
    }
    return CreateFileMappingW(file, sa, protect, hi, lo, name);
}

static DWORD cw7tick0;
static void cw7lograw(const char*tag,ULONG_PTR a,ULONG_PTR b,ULONG_PTR c2,ULONG_PTR d2){
    DWORD e_=GetLastError();
    if(!cw7_debug_enabled())return;
    HANDLE hf=CreateFileA((cw7logpath(cw7lp),cw7lp),0x40000000,7,0,4,0x80,0);
    if(hf==(HANDLE)-1){SetLastError(e_);return;}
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
    SetLastError(e_);
}
BOOL WINAPI cw7_DuplicateHandle(HANDLE sp,HANDLE sh,HANDLE tp,HANDLE*th,DWORD acc,BOOL inh,DWORD opt){
    return DuplicateHandle(sp,sh,tp,th,acc,inh,opt);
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

/* Large-reserve backing: Windows 7 charges very large MEM_RESERVE regions
   against commit, so PartitionAlloc/V8 cages fail before any page is used.
   SEC_RESERVE paging-file sections do not carry that upfront charge and still
   accept MEM_COMMIT in the reserved view. Track the views so VirtualFree can
   emulate the normal private-memory lifecycle. */
#define CW7MAXLARGE 32
#define CW7LARGEMIN 0x20000000ULL
static struct { ULONG_PTR base; ULONG_PTR size; } cw7_large[CW7MAXLARGE];
static int cw7_nlarge;
static volatile LONG cw7_large_lock;

static void cw7_large_enter(void){
    while(InterlockedCompareExchange(&cw7_large_lock,1,0))Sleep(0);
}
static void cw7_large_leave(void){
    InterlockedExchange(&cw7_large_lock,0);
}
static int cw7_large_find(ULONG_PTR base){
    int i;
    for(i=0;i<cw7_nlarge;i++)
        if(cw7_large[i].base==base&&cw7_large[i].size)return i;
    return -1;
}
static int cw7_large_containing(ULONG_PTR addr){
    int i;
    for(i=0;i<cw7_nlarge;i++)
        if(cw7_large[i].size&&addr>=cw7_large[i].base&&addr<cw7_large[i].base+cw7_large[i].size)return i;
    return -1;
}
static void* cw7_large_reserve(void* base,ULONG_PTR size,DWORD prot){
    HANDLE section,view;
    DWORD hi=(DWORD)(size>>32),lo=(DWORD)size;
    /* Unlike private MEM_RESERVE memory, a section object carries a maximum
       protection. Chromium commonly reserves NOACCESS and later makes small
       subranges executable, so the backing object must be executable even
       when the requested initial protection is not. */
    DWORD sp=PAGE_EXECUTE_READWRITE;
    void* r;
    int slot=-1,i;
    (void)prot;
    section=CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,sp|SEC_RESERVE,hi,lo,NULL);
    if(!section)return NULL;
    view=MapViewOfFileEx(section,FILE_MAP_ALL_ACCESS|FILE_MAP_EXECUTE,0,0,size,base);
    CloseHandle(section);
    if(!view)return NULL;
    cw7_large_enter();
    for(i=0;i<CW7MAXLARGE;i++){
        if(i>=cw7_nlarge||!cw7_large[i].size){slot=i;break;}
    }
    if(slot<0){
        cw7_large_leave();
        UnmapViewOfFile(view);
        return NULL;
    }
    cw7_large[slot].base=(ULONG_PTR)view;
    cw7_large[slot].size=size;
    if(slot>=cw7_nlarge)cw7_nlarge=slot+1;
    cw7_large_leave();
    r=view;
    cw7lograw("secres",(ULONG_PTR)base,size,(ULONG_PTR)r,0);
    return r;
}
int WINAPI cw7_VirtualFree(void* base,ULONG_PTR size,DWORD type);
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
        /* win7 kernel32 exports InitializeCriticalSectionEx but rejects the
           win8+ flag bits; callers resolving it dynamically must get the
           sanitized wrapper just like static imports do */
        if(!cw7i_stricmp("InitializeCriticalSectionEx",name))return (FARPROC)cw7_InitializeCriticalSectionEx;
    }
    return r;
}

static BOOL cw7_large_decommit(void* base,ULONG_PTR size){
    ULONG_PTR pos=(ULONG_PTR)base;
    ULONG_PTR end=pos+size;
    BOOL ok=TRUE;
    while(pos<end){
        MEMORY_BASIC_INFORMATION mi;
        ULONG_PTR rs,re,z0,z1;
        if(!VirtualQuery((void*)pos,&mi,sizeof(mi)))break;
        rs=(ULONG_PTR)mi.BaseAddress;
        re=rs+mi.RegionSize;
        z0=pos;
        z1=end<re?end:re;
        if(mi.State==MEM_COMMIT&&z1>z0&&(mi.Protect&0xff)!=PAGE_NOACCESS){
            DWORD old=0;
            ULONG_PTR len=z1-z0;
            if(!VirtualProtect((void*)z0,len,PAGE_READWRITE,&old)){
                ok=FALSE;
            }else{
                /* Win7 cannot decommit individual pages inside a SEC_RESERVE
                   view, and MEM_RESET makes later direct VirtualProtect calls
                   fail with ERROR_INVALID_PARAMETER. Preserve correctness
                   instead: zero the pages and make them inaccessible while
                   leaving them committed. The commit charge is not reclaimed,
                   but commit/protect semantics remain usable. */
                memset((void*)z0,0,len);
                if(!VirtualProtect((void*)z0,len,PAGE_NOACCESS,&old))ok=FALSE;
            }
        }
        if(re<=pos)break;
        pos=re;
    }
    return ok;
}

void* WINAPI cw7_VirtualAlloc(void* base,ULONG_PTR size,DWORD type,DWORD prot){
    void* r;
    /* Empirically verified on Win7 (sectest2/3): native VirtualAlloc handles
       MEM_RESERVE of 512MB-4TB including high-address and exact-base requests,
       with correct commit accounting and zero-filled recommit. The old
       SEC_RESERVE section emulation was unnecessary and harmful: emulated
       decommit never released commit charge and skipped zeroing NOACCESS-but-
       committed pages, both memory exhaustion and stale-content corruption.
       Pass everything through to the real implementation. */

    type&=~0x00020000u; /* MEM_RESERVE_PLACEHOLDER: win8+ only */
    type&=~0x00040000u; /* MEM_REPLACE_PLACEHOLDER */
    r=VirtualAlloc(base,size,type,prot);
    if(r){
        if(size>=0x1000000)cw7lograw("vay",(ULONG_PTR)base,size,(ULONG_PTR)r,(ULONG_PTR)type);
        return r;
    }

    cw7lograw("vaf",(ULONG_PTR)base,size,(ULONG_PTR)type,(ULONG_PTR)GetLastError());
    cw7lograw("vafp",(ULONG_PTR)prot,0,0,0);
    return 0;
}

int WINAPI cw7_VirtualFree(void* base,ULONG_PTR size,DWORD type){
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
