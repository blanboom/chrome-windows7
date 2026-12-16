/* api-ms-win-core-winrt-error-l1-1-0 replacement for Win7.
   Win7 has no WinRT error channel; report capture failure so callers take
   their no-error-info path instead of crashing. */
typedef int BOOL;
typedef long HRESULT;
typedef void *HSTRING;
BOOL RoOriginateError(HRESULT error, HSTRING message) {
    (void)error; (void)message;
    return 0;
}
