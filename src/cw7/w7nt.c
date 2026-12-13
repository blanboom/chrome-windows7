#include <windows.h>
#include <winternl.h>
int _tls_index = 0;

/* Chromium's HandleCloserAgent needs ProcessHandleTable (Windows 8+)
   to close inherited handles before the renderer accepts work. On Win7
   reconstruct only our own table at single-threaded sandbox startup.
   Return an error rather than a partial set if the count changes. */
NTSTATUS NTAPI cw7_QueryProcess(HANDLE process, PROCESSINFOCLASS info,
                               PVOID buffer, ULONG size, PULONG written) {
    NTSTATUS status = NtQueryInformationProcess(process, info, buffer, size, written);
    if ((ULONG)info != 58 || process != GetCurrentProcess() ||
        status != (NTSTATUS)0xc0000003 || !buffer || !written)
        return status;

    /* A loader worker may release handles during enumeration. Require a
       stable count and retry the entire scan if the table changed. */
    ULONG *handles = buffer;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        DWORD count, current;
        if (!GetProcessHandleCount(process, &count) || count > size / sizeof(ULONG))
            return status;
        ULONG found = 0;
        for (ULONG value = 4; found < count && value <= 0x40000; value += 4) {
            DWORD flags;
            if (GetHandleInformation((HANDLE)(ULONG_PTR)value, &flags))
                handles[found++] = value;
            if (!(value & 0xfff) && GetProcessHandleCount(process, &current) &&
                current != count)
                break;
        }
        if (found == count && GetProcessHandleCount(process, &current) && current == count) {
            *written = found * sizeof(ULONG);
            return 0;
        }
    }
    return status;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    return TRUE;
}
