#include "miniwin.h"

typedef struct _HSTRING_IMPL {
  unsigned int length;
  unsigned int owned;
  unsigned short* data;
} HSTRING_IMPL;

typedef void* HSTRING;
typedef void HSTRING_HEADER;

HRESULT WINAPI RoInitializeImpl(int type) {
  DWORD coinit = (type == 1) ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED;
  return CoInitializeEx(NULL, coinit);
}
void WINAPI RoUninitializeImpl(void) { CoUninitialize(); }
HRESULT WINAPI RoGetActivationFactoryImpl(void* activatableClassId, void* iid, void** factory) {
  if (factory) *factory = 0;
  return (HRESULT)0x80040111L;
}
HRESULT WINAPI RoActivateInstanceImpl(void* activatableClassId, void** instance) {
  if (instance) *instance = 0;
  return (HRESULT)0x80040111L;
}

HRESULT WINAPI WindowsCreateStringImpl(const unsigned short* source, unsigned int length, HSTRING* out) {
  HSTRING_IMPL* s;
  if (!out) return E_INVALIDARG;
  *out = 0;
  s = (HSTRING_IMPL*)HeapAlloc(GetProcessHeap(), 0, sizeof(HSTRING_IMPL) + (length + 1) * sizeof(unsigned short));
  if (!s) return E_OUTOFMEMORY;
  s->length = length;
  s->owned = 1;
  s->data = (unsigned short*)(s + 1);
  if (source && length) CopyMemory(s->data, source, length * sizeof(unsigned short));
  s->data[length] = 0;
  *out = (HSTRING)s;
  return S_OK;
}
HRESULT WINAPI WindowsCreateStringReferenceImpl(const unsigned short* source, unsigned int length, HSTRING_HEADER* header, HSTRING* out) {
  HSTRING_IMPL* s = (HSTRING_IMPL*)header;
  if (!header || !out || (!source && length)) return E_INVALIDARG;
  s->length = length;
  s->owned = 0;
  s->data = (unsigned short*)source;
  *out = (HSTRING)s;
  return S_OK;
}
HRESULT WINAPI WindowsDeleteStringImpl(HSTRING string) {
  HSTRING_IMPL* s = (HSTRING_IMPL*)string;
  if (!s) return S_OK;
  if (s->owned) HeapFree(GetProcessHeap(), 0, s);
  return S_OK;
}
const unsigned short* WINAPI WindowsGetStringRawBufferImpl(HSTRING string, unsigned int* length) {
  HSTRING_IMPL* s = (HSTRING_IMPL*)string;
  if (!s) {
    if (length) *length = 0;
    return L"";
  }
  if (length) *length = s->length;
  return s->data;
}

int WINAPI DllMainCRTStartup(void* instance, unsigned long reason, void* reserved) { return 1; }
