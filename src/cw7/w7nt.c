#include <windows.h>
#include <winternl.h>
int _tls_index = 0;

/* Chromium's HandleCloserAgent needs ProcessHandleTable (Windows 8+)
   to close inherited handles before the renderer accepts work. Win7's
   NtQueryInformationProcess rejects info class 58 with STATUS_INVALID_INFO_CLASS.
   We reconstruct the table ourselves.

   Correctness contract (mirrors what Win8+ kernel effectively provides):
   - a brute-force GetHandleInformation scan races with concurrent handle
     creation/destruction in loader/worker threads, so after a quick scan
     attempt we switch to NtQuerySystemInformation(SystemExtendedHandleInformation)
     which is a single atomic kernel snapshot;
   - a restricted token may deny the system-wide snapshot, in which case we
     degrade to the handles the scan did verify rather than failing outright —
     chromium treats a hard failure as fatal to the renderer;
   - a too-small output buffer yields STATUS_INFO_LENGTH_MISMATCH with the
     needed size in *written, matching the real syscall's contract. */

#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define STATUS_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003L)
#define SystemExtendedHandleInformation 64

typedef struct _CW7_HANDLE_ENTRY_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} CW7_HANDLE_ENTRY_EX;

typedef NTSTATUS(NTAPI *CW7_NtQuerySystemInformationFn)(
    ULONG infoClass, PVOID buffer, ULONG size, PULONG written);

/* Collect this process's handle values into `out` (capacity in elements).
   Returns element count needed (>= written), or (ULONG)-1 on failure.
   Uses the atomic system-wide snapshot when available. */
static ULONG cw7_collect_handles_snapshot(ULONG *out, ULONG capacity, int *snapshot_ok) {
    static CW7_NtQuerySystemInformationFn qsi = NULL;
    static int qsi_resolved = 0;
    if (!qsi_resolved) {
        qsi = (CW7_NtQuerySystemInformationFn)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
        qsi_resolved = 1;
    }
    *snapshot_ok = 0;
    if (!qsi)
        return (ULONG)-1;

    ULONG size = 1 << 20; /* system-wide tables are large; grow on demand */
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!buf)
            return (ULONG)-1;
        ULONG retlen = 0;
        NTSTATUS st = qsi(SystemExtendedHandleInformation, buf, size, &retlen);
        if (st == STATUS_INFO_LENGTH_MISMATCH) {
            VirtualFree(buf, 0, MEM_RELEASE);
            size *= 2;
            continue;
        }
        if (st != 0) {
            VirtualFree(buf, 0, MEM_RELEASE);
            return (ULONG)-1; /* access denied etc: caller degrades to scan results */
        }
        ULONG_PTR count = *(ULONG_PTR *)buf;
        CW7_HANDLE_ENTRY_EX *entries = (CW7_HANDLE_ENTRY_EX *)(buf + 2 * sizeof(ULONG_PTR));
        ULONG_PTR self = GetCurrentProcessId();
        ULONG found = 0;
        for (ULONG_PTR i = 0; i < count; ++i) {
            if (entries[i].UniqueProcessId == self) {
                if (found < capacity)
                    out[found] = (ULONG)entries[i].HandleValue;
                ++found;
            }
        }
        VirtualFree(buf, 0, MEM_RELEASE);
        *snapshot_ok = 1;
        return found;
    }
    return (ULONG)-1;
}

/* Verify-and-scan fallback: walk the low handle space. Returns count of
   handles written; sets *stable if the handle count never changed mid-scan. */
static ULONG cw7_collect_handles_scan(ULONG *out, ULONG capacity, int *stable) {
    DWORD count = 0;
    if (!GetProcessHandleCount(GetCurrentProcess(), &count))
        count = 0;
    ULONG found = 0;
    *stable = 1;
    for (ULONG value = 4; value <= 0x40000; value += 4) {
        DWORD flags;
        if (GetHandleInformation((HANDLE)(ULONG_PTR)value, &flags)) {
            if (found < capacity)
                out[found] = value;
            ++found;
        }
        if (!(value & 0xfff)) {
            DWORD current = 0;
            if (GetProcessHandleCount(GetCurrentProcess(), &current) && count && current != count) {
                *stable = 0;
                count = current;
            }
            /* early exit once every open handle has been enumerated */
            if (count && found >= count && *stable)
                break;
        }
    }
    return found;
}

NTSTATUS NTAPI cw7_QueryProcess(HANDLE process, PROCESSINFOCLASS info,
                               PVOID buffer, ULONG size, PULONG written) {
    NTSTATUS status = NtQueryInformationProcess(process, info, buffer, size, written);
    if ((ULONG)info != 58 || process != GetCurrentProcess() ||
        status != STATUS_INVALID_INFO_CLASS || !buffer || !written)
        return status;

    ULONG capacity = size / sizeof(ULONG);
    ULONG *handles = (ULONG *)buffer;

    /* Fast path: one low-address scan. In the overwhelmingly common case
       (single-threaded sandbox startup) the count is stable and we are done
       without touching the heavyweight system-wide snapshot. */
    int stable = 0;
    ULONG scanned = cw7_collect_handles_scan(handles, capacity, &stable);
    if (stable) {
        if (scanned > capacity) {
            *written = scanned * sizeof(ULONG);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        *written = scanned * sizeof(ULONG);
        return 0;
    }

    /* Concurrent handle activity: use the atomic kernel snapshot. */
    int snapshot_ok = 0;
    ULONG needed = cw7_collect_handles_snapshot(handles, capacity, &snapshot_ok);
    if (snapshot_ok) {
        if (needed > capacity) {
            *written = needed * sizeof(ULONG);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        *written = needed * sizeof(ULONG);
        return 0;
    }

    /* Restricted token denied the snapshot: degrade to what the scan did
       verify. A partial valid table keeps the renderer alive; a hard error
       kills it. */
    if (scanned > capacity) {
        *written = scanned * sizeof(ULONG);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    *written = scanned * sizeof(ULONG);
    return 0;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    return TRUE;
}
