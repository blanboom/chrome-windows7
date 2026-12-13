#ifndef MINIWIN_H
#define MINIWIN_H
typedef void VOID;
typedef void* HANDLE;
typedef void* PVOID;
typedef const void* PCVOID;
typedef unsigned long DWORD;
typedef unsigned long ULONG;
typedef unsigned int UINT;
typedef unsigned short USHORT;
typedef unsigned char UCHAR;
typedef unsigned long long ULONGLONG;
typedef unsigned long long SIZE_T;
typedef long LONG;
typedef long HRESULT;
typedef int BOOL;
typedef unsigned short wchar_t_mini_unused;
#define WINAPI __stdcall
#define TRUE 1
#define FALSE 0
#define NULL ((void*)0)
#define S_OK ((HRESULT)0)
#define E_INVALIDARG ((HRESULT)0x80070057L)
#define E_OUTOFMEMORY ((HRESULT)0x8007000EL)
#define ERROR_INVALID_PARAMETER 87L
#define ERROR_OUT_OF_MEMORY 14L
#define ERROR_TIMEOUT 1460L
#define ERROR_INVALID_FUNCTION 1L
#define WAIT_TIMEOUT 0x102L
#define COINIT_APARTMENTTHREADED 0x0
#define COINIT_MULTITHREADED 0x2
typedef struct _MINI_CRITICAL_SECTION {
  void* DebugInfo;
  LONG LockCount;
  LONG RecursionCount;
  HANDLE OwningThread;
  HANDLE LockSemaphore;
  unsigned long long SpinCount;
} MINI_CRITICAL_SECTION;
#define CRITICAL_SECTION MINI_CRITICAL_SECTION
__declspec(dllimport) void WINAPI InitializeCriticalSection(CRITICAL_SECTION*);
__declspec(dllimport) void WINAPI EnterCriticalSection(CRITICAL_SECTION*);
__declspec(dllimport) void WINAPI LeaveCriticalSection(CRITICAL_SECTION*);
__declspec(dllimport) HANDLE WINAPI CreateEventW(void*, BOOL, BOOL, const unsigned short*);
__declspec(dllimport) DWORD WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL WINAPI CloseHandle(HANDLE);
__declspec(dllimport) BOOL WINAPI SetEvent(HANDLE);
__declspec(dllimport) void WINAPI Sleep(DWORD);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) void* WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI HeapFree(HANDLE, DWORD, void*);
__declspec(dllimport) DWORD WINAPI GetLastError(void);
__declspec(dllimport) void WINAPI SetLastError(DWORD);
__declspec(dllimport) HRESULT WINAPI CoInitializeEx(void*, DWORD);
__declspec(dllimport) void WINAPI CoUninitialize(void);
static LONG MiniInterlockedCompareExchange(volatile LONG* d, LONG e, LONG c) { return _InterlockedCompareExchange(d,e,c); }
static LONG MiniInterlockedExchange(volatile LONG* d, LONG e) { return _InterlockedExchange(d,e); }
#define InterlockedCompareExchange MiniInterlockedCompareExchange
#define InterlockedExchange MiniInterlockedExchange
static void MiniCopyMemory(void* d, const void* s, SIZE_T n) { SIZE_T i; unsigned char* dd=(unsigned char*)d; const unsigned char* ss=(const unsigned char*)s; for(i=0;i<n;i++) dd[i]=ss[i]; }
#define CopyMemory MiniCopyMemory
#endif
