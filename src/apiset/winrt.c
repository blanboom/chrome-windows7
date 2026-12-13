#define WINAPI __stdcall
int _tls_index = 0;
/* api-ms-win-core-winrt-l1-1-0.dll for Win7: real semantics via ole32 COM apartment init.
   RoInitialize(type): RO_INIT_SINGLETHREADED=0 -> COINIT_APARTMENTTHREADED,
                       RO_INIT_MULTITHREADED=1  -> COINIT_MULTITHREADED.
   This reproduces exact HRESULTs incl RPC_E_CHANGED_MODE which Chrome CHECKs for. */
typedef long HRESULT;
typedef void* LPVOID;
typedef unsigned long DWORD;
typedef const void* REFGUID;
typedef const void* REFIID;

__declspec(dllimport) HRESULT __stdcall CoInitializeEx(LPVOID, DWORD);
__declspec(dllimport) void __stdcall CoUninitialize(void);

HRESULT WINAPI RoInitialize(int type) {
    DWORD coinit = (type == 0) ? 0x2u : 0x0u;
    return CoInitializeEx(0, coinit);
}
void WINAPI RoUninitialize(void) {
    CoUninitialize();
}
/* WinRT factories do not exist on win7: report class-not-registered so callers
   take their feature-unavailable path. */
HRESULT WINAPI RoGetActivationFactory(void* activatableClassId, REFGUID iid, void** factory) {
    (void)activatableClassId; (void)iid;
    if (factory) *factory = 0;
    return (HRESULT)0x80040154L; /* REGDB_E_CLASSNOTREG */
}
HRESULT WINAPI RoActivateInstance(void* activatableClassId, void** instance) {
    (void)activatableClassId;
    if (instance) *instance = 0;
    return (HRESULT)0x80040154L;
}
HRESULT WINAPI RoGetApartmentIdentifier(unsigned long long* id) {
    if (!id) return (HRESULT)0x80070057L;
    *id = 0;
    return 0;
}
int __stdcall DllMainCRTStartup(void* h, unsigned long r, void* x) {
    (void)h; (void)r; (void)x;
    return 1;
}
