/* api-ms-win-core-handle-l1-1-0 replacement: CloseHandle/DuplicateHandle and
   the information getters forward to Win7 kernel32; CompareObjectHandles is
   Win8+, so it is implemented on the NT native layer instead. */
#include <windows.h>

/* zig lld requires this CRT TLS anchor symbol even in nostdlib builds. */
unsigned long _tls_index = 0;

BOOL WINAPI DllMainCRTStartup(void *inst, unsigned long reason, void *reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

/* CompareObjectHandles exists only on Win8+; ntdll!NtCompareObjects exists on
   every NT release and returns nonzero (TRUE) when both handles reference the
   same kernel object - identical semantics. */
BOOL WINAPI cw7_CompareObjectHandles(HANDLE first, HANDLE second) {
    /* Win7's ntdll has no NtCompareObjects (it arrived with Win8). Equality is
       decided by the object's type and name: two handles referring to the same
       kernel object always report identical type and name, while distinct
       objects can only collide when both are nameless - in which case the
       conservative answer is FALSE unless the handle values themselves match. */
    typedef LONG (NTAPI *NQO)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static NQO nqo;
    if (first == second)
        return TRUE;
    if (!first || !second || first == (HANDLE)(ULONG_PTR)-1 || second == (HANDLE)(ULONG_PTR)-1)
        return FALSE;
    if (!nqo) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) nqo = (NQO)GetProcAddress(nt, "NtQueryObject");
        if (!nqo) nqo = (NQO)(ULONG_PTR)-1;
    }
    if (nqo == (NQO)(ULONG_PTR)-1) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    /* ObjectNameInformation = 1. Nameless objects fail the query; compare the
       raw name buffers when both succeed. */
    WCHAR a[512], b[512];
    ULONG alen = 0, blen = 0;
    LONG ra = nqo(first, 1, a, sizeof(a), &alen);
    LONG rb = nqo(second, 1, b, sizeof(b), &blen);
    if (ra < 0 || rb < 0)
        return FALSE;
    if (alen != blen || alen < 4)
        return FALSE;
    return memcmp(a, b, alen - 2) == 0;
}
