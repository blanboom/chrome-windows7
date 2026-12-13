#include "miniwin.h"

typedef struct _WAITER {
  volatile LONG occupied;
  volatile void* address;
  HANDLE event;
} WAITER;

#define MAX_WAITERS 512
static WAITER g_waiters[MAX_WAITERS];
static CRITICAL_SECTION g_lock;
static LONG g_lock_init;

static void EnsureLock(void) {
  if (InterlockedCompareExchange(&g_lock_init, 1, 0) == 0) {
    InitializeCriticalSection(&g_lock);
    InterlockedExchange(&g_lock_init, 2);
  } else {
    while (g_lock_init != 2) Sleep(0);
  }
}

static int AddressEqual(volatile const void* a, const void* b, SIZE_T size) {
  switch (size) {
    case 1: return *(volatile unsigned char*)a == *(unsigned char*)b;
    case 2: return *(volatile unsigned short*)a == *(unsigned short*)b;
    case 4: return *(volatile unsigned long*)a == *(unsigned long*)b;
    case 8: return *(volatile unsigned long long*)a == *(unsigned long long*)b;
    default: {
      SIZE_T i;
      const UCHAR* pa=(const UCHAR*)a;
      const UCHAR* pb=(const UCHAR*)b;
      for(i=0;i<size;i++) if(pa[i]!=pb[i]) return 0;
      return 1;
    }
  }
}

BOOL WINAPI WaitOnAddressImpl(volatile VOID* Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds) {
  HANDLE event;
  int slot=-1;
  DWORD wr;
  EnsureLock();
  if (AddressSize!=1 && AddressSize!=2 && AddressSize!=4 && AddressSize!=8) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  for (;;) {
    int i;
    EnterCriticalSection(&g_lock);
    if (!AddressEqual(Address, CompareAddress, AddressSize)) {
      LeaveCriticalSection(&g_lock);
      return TRUE;
    }
    for (i=0;i<MAX_WAITERS;i++) {
      if (!g_waiters[i].occupied) { slot=i; break; }
    }
    if (slot < 0) {
      LeaveCriticalSection(&g_lock);
      SetLastError(ERROR_OUT_OF_MEMORY);
      return FALSE;
    }
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!event) {
      LeaveCriticalSection(&g_lock);
      return FALSE;
    }
    g_waiters[slot].address = Address;
    g_waiters[slot].event = event;
    InterlockedExchange(&g_waiters[slot].occupied, 1);
    LeaveCriticalSection(&g_lock);

    wr = WaitForSingleObject(event, dwMilliseconds);

    EnterCriticalSection(&g_lock);
    g_waiters[slot].event = NULL;
    g_waiters[slot].address = NULL;
    InterlockedExchange(&g_waiters[slot].occupied, 0);
    LeaveCriticalSection(&g_lock);
    CloseHandle(event);

    if (wr == WAIT_TIMEOUT) {
      SetLastError(ERROR_TIMEOUT);
      return FALSE;
    }
  }
}

VOID WINAPI WakeByAddressSingleImpl(PVOID Address) {
  int i;
  EnsureLock();
  EnterCriticalSection(&g_lock);
  for (i=0;i<MAX_WAITERS;i++) {
    if (g_waiters[i].occupied && g_waiters[i].address == Address && g_waiters[i].event) {
      SetEvent(g_waiters[i].event);
      break;
    }
  }
  LeaveCriticalSection(&g_lock);
}

VOID WINAPI WakeByAddressAllImpl(PVOID Address) {
  int i;
  EnsureLock();
  EnterCriticalSection(&g_lock);
  for (i=0;i<MAX_WAITERS;i++) {
    if (g_waiters[i].occupied && g_waiters[i].address == Address && g_waiters[i].event) {
      SetEvent(g_waiters[i].event);
    }
  }
  LeaveCriticalSection(&g_lock);
}

int WINAPI DllMainCRTStartup(void* instance, unsigned long reason, void* reserved) { return 1; }
