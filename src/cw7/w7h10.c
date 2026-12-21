/* api-ms-win-core-handle-l1-1-0 replacement: every function in the contract
   exists natively on Win7 kernel32, so this is a pure forwarder (see the
   .def). Only the CRT-less entry point lives here. */
#include <windows.h>

/* zig lld requires this CRT TLS anchor symbol even in nostdlib builds. */
unsigned long _tls_index = 0;
BOOL WINAPI DllMainCRTStartup(void *inst, unsigned long reason, void *reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}
