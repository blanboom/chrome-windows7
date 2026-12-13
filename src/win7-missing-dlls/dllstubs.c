int _tls_index;
#include <windows.h>

#ifndef E_NOTIMPL
#define E_NOTIMPL ((HRESULT)0x80004001L)
#endif

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
  (void)h; (void)reason; (void)reserved;
  return TRUE;
}

HRESULT WINAPI D3D12CreateDevice_Impl(IUnknown *adapter, UINT level, const void *iid, void **device) {
  (void)adapter; (void)level; (void)iid;
  if (device) *device = NULL;
  return E_NOTIMPL;
}

HRESULT WINAPI DCompositionCreateDevice_Impl(void *dxgi_device, const void *iid, void **device) {
  (void)dxgi_device; (void)iid;
  if (device) *device = NULL;
  return E_NOTIMPL;
}

HRESULT WINAPI DCompositionCreateSurfaceHandle_Impl(DWORD desired_access, void *security_attributes, HANDLE *surface_handle) {
  (void)desired_access; (void)security_attributes;
  if (surface_handle) *surface_handle = NULL;
  return E_NOTIMPL;
}
