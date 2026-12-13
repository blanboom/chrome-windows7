#include "miniwin.h"

BOOL WINAPI CompareObjectHandlesImpl(HANDLE first, HANDLE second) {
  return first == second;
}
HRESULT WINAPI SetProcessDpiAwarenessImpl(int value) { return S_OK; }
HRESULT WINAPI GetScaleFactorForMonitorImpl(void* monitor, int* scale) {
  if (!scale) return E_INVALIDARG;
  *scale = 100;
  return S_OK;
}
HRESULT WINAPI GetDpiForMonitorImpl(void* monitor, int type, unsigned int* dpi_x, unsigned int* dpi_y) {
  if (!dpi_x || !dpi_y) return E_INVALIDARG;
  *dpi_x = 96;
  *dpi_y = 96;
  return S_OK;
}
int WINAPI DllMainCRTStartup(void* instance, unsigned long reason, void* reserved) { return 1; }
