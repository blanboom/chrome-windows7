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
    typedef LONG (NTAPI *NCO)(HANDLE, HANDLE);
    static NCO nco;
    if (!nco) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) nco = (NCO)GetProcAddress(nt, "NtCompareObjects");
        if (!nco) nco = (NCO)(ULONG_PTR)-1;
    }
    if (nco == (NCO)(ULONG_PTR)-1) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return nco(first, second) != 0;
}
