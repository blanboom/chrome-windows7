int _tls_index;
#include <windows.h>

#ifndef E_NOTIMPL
#define E_NOTIMPL ((HRESULT)0x80004001L)
#endif
#ifndef REGDB_E_CLASSNOTREG
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#endif

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
  (void)h; (void)reason; (void)reserved;
  return TRUE;
}

/* ---------- api-ms-win-core-winrt-l1-1-0 ---------- */
HRESULT WINAPI RoInitialize_Impl(int type) {
  (void)type;
  return E_NOTIMPL;
}

VOID WINAPI RoUninitialize_Impl(void) {}

HRESULT WINAPI RoActivateInstance_Impl(void *hstring, void **instance) {
  (void)hstring;
  if (instance) *instance = NULL;
  return E_NOTIMPL;
}

HRESULT WINAPI RoGetActivationFactory_Impl(void *hstring, const void *iid, void **factory) {
  (void)hstring; (void)iid;
  if (factory) *factory = NULL;
  return REGDB_E_CLASSNOTREG;
}

/* ---------- api-ms-win-core-winrt-string-l1-1-0 ----------
   Minimal real HSTRING implementation so callers that only create,
   read, and delete strings keep working even though WinRT itself is
   stubbed out. Layout matches the documented Windows string buffer:
   length-prefixed UTF-16 with trailing NUL. */
typedef struct HSTRING_STRUCT {
  UINT32 length;
  WCHAR data[1];
} HSTRING_STRUCT;

HRESULT WINAPI WindowsCreateString_Impl(const WCHAR *source, UINT32 length, void **string) {
  HSTRING_STRUCT *h;
  if (!string) return E_INVALIDARG;
  *string = NULL;
  if (!source && length) return E_INVALIDARG;
  h = (HSTRING_STRUCT*)HeapAlloc(GetProcessHeap(), 0, sizeof(UINT32) + (length + 1) * sizeof(WCHAR));
  if (!h) return E_OUTOFMEMORY;
  h->length = length;
  if (source && length) memcpy(h->data, source, length * sizeof(WCHAR));
  h->data[length] = 0;
  *string = h;
  return S_OK;
}

HRESULT WINAPI WindowsCreateStringReference_Impl(const WCHAR *source, UINT32 length, void *header, void **string) {
  /* WinRT is stubbed out entirely, so these strings never cross into a
     real Windows Runtime object. Copy onto the heap like a normal
     string; the small leak is acceptable for this compatibility shim. */
  (void)header;
  return WindowsCreateString_Impl(source, length, string);
}

HRESULT WINAPI WindowsDeleteString_Impl(void *string) {
  if (!string) return S_OK;
  HeapFree(GetProcessHeap(), 0, string);
  return S_OK;
}

const WCHAR* WINAPI WindowsGetStringRawBuffer_Impl(void *string, UINT32 *length) {
  HSTRING_STRUCT *h = (HSTRING_STRUCT*)string;
  if (!h) {
    if (length) *length = 0;
    return NULL;
  }
  if (length) *length = h->length;
  return h->data;
}

/* ---------- api-ms-win-shcore-scaling-l1-1-1 ---------- */
typedef enum { PROCESS_DPI_UNAWARE = 0, PROCESS_SYSTEM_DPI_AWARE = 1, PROCESS_PER_MONITOR_DPI_AWARE = 2 } PROCESS_DPI_AWARENESS_T;
typedef enum { SCALE_100_PERCENT = 100, SCALE_140_PERCENT = 140, SCALE_180_PERCENT = 180 } DEVICE_SCALE_FACTOR_T;
typedef enum { MDT_EFFECTIVE_DPI = 0, MDT_ANGULAR_DPI = 1, MDT_RAW_DPI = 2, MDT_DEFAULT = 0 } MONITOR_DPI_TYPE_T;

HRESULT WINAPI GetDpiForMonitor_Impl(HMONITOR hmon, int dpiType, UINT *dpiX, UINT *dpiY) {
  (void)hmon; (void)dpiType;
  if (dpiX) *dpiX = 96;
  if (dpiY) *dpiY = 96;
  return S_OK;
}

HRESULT WINAPI GetScaleFactorForMonitor_Impl(HMONITOR hmon, int *scale) {
  (void)hmon;
  if (scale) *scale = 100;
  return S_OK;
}

HRESULT WINAPI SetProcessDpiAwareness_Impl(int awareness) {
  (void)awareness;
  return S_OK;
}

/* ---------- api-ms-win-power-base-l1-1-0 ---------- */
typedef struct _CALLNTPI_ARGS { ULONG code; PVOID in; ULONG inlen; PVOID out; ULONG outlen; } CALLNTPI_ARGS;

NTSTATUS WINAPI CallNtPowerInformation_Impl(int level, PVOID input, ULONG inlen, PVOID output, ULONG outlen) {
  typedef NTSTATUS (WINAPI *F)(int, PVOID, ULONG, PVOID, ULONG);
  static F fp = NULL;
  if (!fp) {
    HMODULE m = GetModuleHandleW(L"powrprof.dll");
    if (!m) m = LoadLibraryW(L"powrprof.dll");
    if (m) fp = (F)GetProcAddress(m, "CallNtPowerInformation");
  }
  if (!fp) return (NTSTATUS)0xC0000002L; /* STATUS_NOT_IMPLEMENTED */
  return fp(level, input, inlen, output, outlen);
}

/* POWER_PLATFORM_ROLE: 1 == PlatformRoleDesktop */
DWORD WINAPI PowerDeterminePlatformRoleEx_Impl(ULONG version) {
  (void)version;
  return 1;
}

/* ---------- api-ms-win-power-setting-l1-1-0 ----------
   Forwarders are declared in the .def file to powrprof.dll, which
   exports all three functions on Windows 7. */
