int _tls_index;
#include <windows.h>

#define BUCKETS 64
static CRITICAL_SECTION g_lock;
static CONDITION_VARIABLE g_cv[BUCKETS];
static LONG g_init = 0;

static void ensure_init(void) {
  if (InterlockedCompareExchange(&g_init, 1, 0) == 0) {
    int i;
    InitializeCriticalSection(&g_lock);
    for (i = 0; i < BUCKETS; i++) InitializeConditionVariable(&g_cv[i]);
    InterlockedExchange(&g_init, 2);
  } else {
    while (InterlockedCompareExchange(&g_init, 2, 2) != 2) Sleep(1);
  }
}

static int bucketof(volatile VOID *addr) {
  return (int)((((unsigned __int64)(unsigned long long)addr) >> 3) % BUCKETS);
}

BOOL WINAPI WaitOnAddress_Impl(volatile VOID *Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds) {
  BOOL res = TRUE;
  int b;
  ensure_init();
  b = bucketof(Address);
  EnterCriticalSection(&g_lock);
  while (TRUE) {
    int cmp = 0;
    if (AddressSize == 1) cmp = (*(volatile UCHAR*)Address != *(UCHAR*)CompareAddress);
    else if (AddressSize == 2) cmp = (*(volatile USHORT*)Address != *(USHORT*)CompareAddress);
    else if (AddressSize == 4) cmp = (*(volatile ULONG*)Address != *(ULONG*)CompareAddress);
    else if (AddressSize == 8) cmp = (*(volatile unsigned long long*)Address != *(unsigned long long*)CompareAddress);
    if (cmp) break;
    if (!SleepConditionVariableCS(&g_cv[b], &g_lock, dwMilliseconds)) {
      if (GetLastError() == ERROR_TIMEOUT) res = FALSE;
      break;
    }
  }
  LeaveCriticalSection(&g_lock);
  return res;
}

VOID WINAPI WakeByAddressSingle_Impl(PVOID Address) {
  int b;
  ensure_init();
  b = bucketof((volatile VOID*)Address);
  EnterCriticalSection(&g_lock);
  WakeConditionVariable(&g_cv[b]);
  LeaveCriticalSection(&g_lock);
}

VOID WINAPI WakeByAddressAll_Impl(PVOID Address) {
  int b;
  ensure_init();
  b = bucketof((volatile VOID*)Address);
  EnterCriticalSection(&g_lock);
  WakeAllConditionVariable(&g_cv[b]);
  LeaveCriticalSection(&g_lock);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
  (void)h; (void)reason; (void)reserved;
  return TRUE;
}
