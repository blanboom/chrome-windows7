#define UNICODE
#define _UNICODE
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <dpapi.h>

int _tls_index;
#define PROV_MAGIC 0x43575650u
#define KEY_MAGIC 0x4357564bu
#define KEYLEN 32u
#ifndef NTE_EXISTS
#define NTE_EXISTS ((SECURITY_STATUS)0x8009000FL)
#endif
#ifndef NTE_BAD_KEYSET
#define NTE_BAD_KEYSET ((SECURITY_STATUS)0x80090016L)
#endif
#ifndef NTE_NOT_SUPPORTED
#define NTE_NOT_SUPPORTED ((SECURITY_STATUS)0x80090029L)
#endif
#ifndef NTE_INVALID_HANDLE
#define NTE_INVALID_HANDLE ((SECURITY_STATUS)0x80090026L)
#endif
#ifndef NTE_BAD_KEY_STATE
#define NTE_BAD_KEY_STATE ((SECURITY_STATUS)0x8009000CL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((SECURITY_STATUS)0xC0000023L)
#endif

typedef struct { DWORD magic; } Prov;
typedef struct {
  DWORD magic;
  WCHAR name[128];
  BYTE key[KEYLEN];
  DWORD key_len;
  BOOL finalized;
} Key;

static void clean_name(LPCWSTR in, LPWSTR out, DWORD outlen) {
  DWORD i;
  if (!in || !*in) in = L"ephemeral";
  for (i = 0; i + 1 < outlen && in[i]; i++) {
    WCHAR c = in[i];
    out[i] = (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') ? L'_' : c;
  }
  out[i] = 0;
}

static void base_dir(LPWSTR out) {
  DWORD n = GetEnvironmentVariableW(L"ProgramData", out, MAX_PATH);
  if (!n || n >= MAX_PATH) lstrcpyW(out, L"C:\\ProgramData");
}

static void make_key_path(LPCWSTR name, LPWSTR path, DWORD chars) {
  WCHAR safe[128], root[MAX_PATH];
  base_dir(root);
  clean_name(name, safe, 128);
  lstrcpyW(path, root);
  lstrcatW(path, L"\\Google\\Chrome\\AppBound\\");
  lstrcatW(path, safe);
  lstrcatW(path, L".key");
  (void)chars;
}

static void ensure_dirs(void) {
  WCHAR root[MAX_PATH], p[MAX_PATH];
  base_dir(root);
  lstrcpyW(p, root); lstrcatW(p, L"\\Google"); CreateDirectoryW(p, NULL);
  lstrcatW(p, L"\\Chrome"); CreateDirectoryW(p, NULL);
  lstrcatW(p, L"\\AppBound"); CreateDirectoryW(p, NULL);
}

static int path_exists(LPCWSTR path) {
  DWORD a = GetFileAttributesW(path);
  return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static SECURITY_STATUS read_key(LPCWSTR name, BYTE *key, DWORD *keylen) {
  WCHAR path[MAX_PATH * 2];
  HANDLE h;
  DWORD size, got = 0;
  BYTE *blob;
  DATA_BLOB in, out;
  SECURITY_STATUS ret = NTE_BAD_KEYSET;
  make_key_path(name, path, MAX_PATH * 2);
  h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return NTE_BAD_KEYSET;
  size = GetFileSize(h, NULL);
  if (!size || size == INVALID_FILE_SIZE || size > 4096) { CloseHandle(h); return NTE_BAD_KEYSET; }
  blob = (BYTE*)HeapAlloc(GetProcessHeap(), 0, size);
  if (blob && ReadFile(h, blob, size, &got, NULL) && got == size) {
    ZeroMemory(&in, sizeof(in)); ZeroMemory(&out, sizeof(out));
    in.cbData = size; in.pbData = blob;
    if (CryptUnprotectData(&in, NULL, NULL, NULL, NULL, 0, &out) && out.cbData == KEYLEN) {
      CopyMemory(key, out.pbData, KEYLEN);
      *keylen = KEYLEN;
      ret = ERROR_SUCCESS;
    }
    if (out.pbData) {
      SecureZeroMemory(out.pbData, out.cbData);
      LocalFree(out.pbData);
    }
  }
  if (blob) { SecureZeroMemory(blob, size); HeapFree(GetProcessHeap(), 0, blob); }
  CloseHandle(h);
  return ret;
}

static SECURITY_STATUS write_key(LPCWSTR name, const BYTE *key, DWORD len) {
  WCHAR path[MAX_PATH * 2];
  DATA_BLOB in, out;
  HANDLE h;
  DWORD wrote = 0;
  SECURITY_STATUS ret = NTE_BAD_KEY_STATE;
  if (len != KEYLEN) return NTE_BAD_KEY_STATE;
  ensure_dirs();
  make_key_path(name, path, MAX_PATH * 2);
  ZeroMemory(&in, sizeof(in)); ZeroMemory(&out, sizeof(out));
  in.cbData = len; in.pbData = (BYTE*)key;
  if (!CryptProtectData(&in, L"ChromeWin7 App-Bound compatibility key", NULL, NULL, NULL, 0, &out)) return NTE_BAD_KEY_STATE;
  h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h != INVALID_HANDLE_VALUE) {
    if (WriteFile(h, out.pbData, out.cbData, &wrote, NULL) && wrote == out.cbData) ret = ERROR_SUCCESS;
    CloseHandle(h);
  }
  SecureZeroMemory(out.pbData, out.cbData);
  LocalFree(out.pbData);
  return ret;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptOpenStorageProvider(NCRYPT_PROV_HANDLE *phProvider, LPCWSTR pszProviderName, DWORD dwFlags) {
  Prov *p;
  (void)pszProviderName; (void)dwFlags;
  if (!phProvider) return NTE_INVALID_HANDLE;
  p = (Prov*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
  if (!p) return NTE_NO_MEMORY;
  p->magic = PROV_MAGIC;
  *phProvider = (NCRYPT_PROV_HANDLE)p;
  return ERROR_SUCCESS;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptOpenKey(NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE *phKey, LPCWSTR pszKeyName, DWORD dwLegacyKeySpec, DWORD dwFlags) {
  Key *k;
  BYTE key[KEYLEN];
  DWORD keylen = 0;
  SECURITY_STATUS st;
  (void)dwLegacyKeySpec; (void)dwFlags;
  if (!hProvider || ((Prov*)hProvider)->magic != PROV_MAGIC || !phKey || !pszKeyName) return NTE_INVALID_HANDLE;
  st = read_key(pszKeyName, key, &keylen);
  if (st) return st;
  k = (Key*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*k));
  if (!k) { SecureZeroMemory(key, sizeof(key)); return NTE_NO_MEMORY; }
  k->magic = KEY_MAGIC;
  lstrcpynW(k->name, pszKeyName, 127);
  CopyMemory(k->key, key, KEYLEN);
  k->key_len = KEYLEN;
  k->finalized = TRUE;
  SecureZeroMemory(key, sizeof(key));
  *phKey = (NCRYPT_KEY_HANDLE)k;
  return ERROR_SUCCESS;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptCreatePersistedKey(NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE *phKey, LPCWSTR pszAlgId, LPCWSTR pszKeyName, DWORD dwLegacyKeySpec, DWORD dwFlags) {
  Key *k;
  WCHAR path[MAX_PATH * 2];
  (void)dwLegacyKeySpec; (void)dwFlags;
  if (!hProvider || ((Prov*)hProvider)->magic != PROV_MAGIC || !phKey || !pszAlgId) return NTE_INVALID_HANDLE;
  if (lstrcmpiW(pszAlgId, BCRYPT_AES_ALGORITHM) != 0) return NTE_NOT_SUPPORTED;
  if (pszKeyName) {
    make_key_path(pszKeyName, path, MAX_PATH * 2);
    if (path_exists(path)) return NTE_EXISTS;
  }
  k = (Key*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*k));
  if (!k) return NTE_NO_MEMORY;
  k->magic = KEY_MAGIC;
  k->key_len = KEYLEN;
  if (pszKeyName) lstrcpynW(k->name, pszKeyName, 127);
  *phKey = (NCRYPT_KEY_HANDLE)k;
  return ERROR_SUCCESS;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptSetProperty(NCRYPT_HANDLE hObject, LPCWSTR pszProperty, PBYTE pbInput, DWORD cbInput, DWORD dwFlags) {
  (void)pszProperty; (void)pbInput; (void)cbInput; (void)dwFlags;
  return hObject ? ERROR_SUCCESS : NTE_INVALID_HANDLE;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptFinalizeKey(NCRYPT_KEY_HANDLE hKey, DWORD dwFlags) {
  Key *k = (Key*)hKey;
  NTSTATUS st;
  SECURITY_STATUS out = ERROR_SUCCESS;
  (void)dwFlags;
  if (!k || k->magic != KEY_MAGIC) return NTE_INVALID_HANDLE;
  if (k->finalized) return ERROR_SUCCESS;
  st = BCryptGenRandom(NULL, k->key, KEYLEN, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (st < 0) return (SECURITY_STATUS)st;
  if (k->name[0]) out = write_key(k->name, k->key, k->key_len);
  if (out == ERROR_SUCCESS) k->finalized = TRUE;
  return out;
}

static SECURITY_STATUS crypt_ecb(Key *k, PBYTE input, DWORD inputlen, PBYTE output, DWORD outputlen, DWORD *result, BOOL encrypt) {
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_KEY_HANDLE bk = NULL;
  BYTE *obj = NULL;
  DWORD objlen = 0, got = 0;
  NTSTATUS st;
  SECURITY_STATUS ret = NTE_BAD_KEY_STATE;
  if (!result) return NTE_INVALID_HANDLE;
  *result = 0;
  if (!k || k->magic != KEY_MAGIC || !k->finalized) return NTE_INVALID_HANDLE;
  if (!input || !inputlen || (inputlen % 16)) return (SECURITY_STATUS)0xC0000206L;
  if (!output && !outputlen) { *result = inputlen; return ERROR_SUCCESS; }
  if (!output || outputlen < inputlen) return STATUS_BUFFER_TOO_SMALL;
  st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0);
  if (st >= 0) st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
  if (st >= 0) st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objlen, sizeof(objlen), &got, 0);
  if (st >= 0) {
    obj = (BYTE*)HeapAlloc(GetProcessHeap(), 0, objlen);
    if (!obj) st = (NTSTATUS)0xC0000017L;
  }
  if (st >= 0) st = BCryptGenerateSymmetricKey(alg, &bk, obj, objlen, k->key, k->key_len, 0);
  if (st >= 0) {
    if (encrypt) st = BCryptEncrypt(bk, input, inputlen, NULL, NULL, 0, output, inputlen, result, 0);
    else st = BCryptDecrypt(bk, input, inputlen, NULL, NULL, 0, output, inputlen, result, 0);
  }
  if (st >= 0 && *result == inputlen) ret = ERROR_SUCCESS;
  else if (st < 0) ret = (SECURITY_STATUS)st;
  if (bk) BCryptDestroyKey(bk);
  if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  if (obj) HeapFree(GetProcessHeap(), 0, obj);
  return ret;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptEncrypt(NCRYPT_KEY_HANDLE hKey, PBYTE pbInput, DWORD cbInput, VOID *pPaddingInfo, PBYTE pbOutput, DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags) {
  (void)pPaddingInfo; (void)dwFlags;
  return crypt_ecb((Key*)hKey, pbInput, cbInput, pbOutput, cbOutput, pcbResult, TRUE);
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptDecrypt(NCRYPT_KEY_HANDLE hKey, PBYTE pbInput, DWORD cbInput, VOID *pPaddingInfo, PBYTE pbOutput, DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags) {
  (void)pPaddingInfo; (void)dwFlags;
  return crypt_ecb((Key*)hKey, pbInput, cbInput, pbOutput, cbOutput, pcbResult, FALSE);
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptFreeObject(NCRYPT_HANDLE hObject) {
  if (!hObject) return NTE_INVALID_HANDLE;
  if (((Prov*)hObject)->magic == PROV_MAGIC) {
    ((Prov*)hObject)->magic = 0;
    HeapFree(GetProcessHeap(), 0, (LPVOID)hObject);
    return ERROR_SUCCESS;
  }
  if (((Key*)hObject)->magic == KEY_MAGIC) {
    SecureZeroMemory((LPVOID)hObject, sizeof(Key));
    HeapFree(GetProcessHeap(), 0, (LPVOID)hObject);
    return ERROR_SUCCESS;
  }
  return NTE_INVALID_HANDLE;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
  (void)inst; (void)reason; (void)reserved;
  return TRUE;
}

/* ---- win8+ surface chrome expects; software-key-store consistent impls ---- */

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptIsAlgSupported(NCRYPT_PROV_HANDLE hProvider, LPCWSTR pszAlgId, DWORD dwFlags) {
  (void)hProvider; (void)dwFlags;
  if (!pszAlgId) return NTE_INVALID_HANDLE;
  if (lstrcmpiW(pszAlgId, BCRYPT_AES_ALGORITHM) == 0) return ERROR_SUCCESS;
  return NTE_NOT_SUPPORTED;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptGetProperty(NCRYPT_HANDLE hObject, LPCWSTR pszProperty, PBYTE pbOutput, DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags) {
  Key *k = (Key*)hObject;
  (void)dwFlags;
  if (!hObject) return NTE_INVALID_HANDLE;
  if (!pcbResult) return NTE_INVALID_HANDLE;
  if (pszProperty && lstrcmpiW(pszProperty, NCRYPT_NAME_PROPERTY) == 0 && k->magic == KEY_MAGIC) {
    DWORD need = (lstrlenW(k->name) + 1) * 2;
    *pcbResult = need;
    if (!pbOutput || cbOutput < need) return STATUS_BUFFER_TOO_SMALL;
    CopyMemory(pbOutput, k->name, need);
    return ERROR_SUCCESS;
  }
  if (pszProperty && lstrcmpiW(pszProperty, NCRYPT_ALGORITHM_PROPERTY) == 0) {
    static const WCHAR aes[] = L"AES";
    DWORD need = sizeof(aes);
    *pcbResult = need;
    if (!pbOutput || cbOutput < need) return STATUS_BUFFER_TOO_SMALL;
    CopyMemory(pbOutput, aes, need);
    return ERROR_SUCCESS;
  }
  *pcbResult = 0;
  return NTE_NOT_SUPPORTED;
}

/* simple blob format for export/import of the software key */
__declspec(dllexport) SECURITY_STATUS WINAPI NCryptExportKey(NCRYPT_KEY_HANDLE hKey, NCRYPT_KEY_HANDLE hExportKey, LPCWSTR pszBlobType, NCryptBufferDesc *pParameterList, PBYTE pbOutput, DWORD cbOutput, DWORD *pcbResult, DWORD dwFlags) {
  Key *k = (Key*)hKey;
  (void)hExportKey; (void)pParameterList; (void)dwFlags;
  if (!k || k->magic != KEY_MAGIC) return NTE_INVALID_HANDLE;
  if (!pcbResult) return NTE_INVALID_HANDLE;
  if (!k->finalized) return NTE_BAD_KEY_STATE;
  *pcbResult = KEYLEN;
  if (!pbOutput || cbOutput < KEYLEN) return STATUS_BUFFER_TOO_SMALL;
  CopyMemory(pbOutput, k->key, KEYLEN);
  (void)pszBlobType;
  return ERROR_SUCCESS;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptImportKey(NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hImportKey, LPCWSTR pszBlobType, NCryptBufferDesc *pParameterList, NCRYPT_KEY_HANDLE *phKey, PBYTE pbInput, DWORD cbInput, DWORD dwFlags) {
  Key *k;
  (void)hImportKey; (void)pParameterList; (void)dwFlags; (void)pszBlobType;
  if (!hProvider || ((Prov*)hProvider)->magic != PROV_MAGIC || !phKey || !pbInput) return NTE_INVALID_HANDLE;
  if (cbInput < KEYLEN) return NTE_INVALID_PARAMETER;
  k = (Key*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*k));
  if (!k) return NTE_NO_MEMORY;
  k->magic = KEY_MAGIC;
  CopyMemory(k->key, pbInput, KEYLEN);
  k->key_len = KEYLEN;
  k->finalized = TRUE;
  *phKey = (NCRYPT_KEY_HANDLE)k;
  return ERROR_SUCCESS;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptSignHash(NCRYPT_KEY_HANDLE hKey, VOID *pPaddingInfo, PBYTE pbHashValue, DWORD cbHash, PBYTE pbSignature, DWORD cbSignature, DWORD *pcbResult, DWORD dwFlags) {
  (void)hKey; (void)pPaddingInfo; (void)pbHashValue; (void)cbHash;
  (void)pbSignature; (void)cbSignature; (void)pcbResult; (void)dwFlags;
  /* aes keys cannot sign; chrome treats failure as unavailable feature, not crash */
  return NTE_NOT_SUPPORTED;
}

__declspec(dllexport) SECURITY_STATUS WINAPI NCryptCreateClaim(NCRYPT_KEY_HANDLE hSubjectKey, NCRYPT_KEY_HANDLE hAuthorityKey, DWORD dwClaimType, NCryptBufferDesc *pParameterList, PBYTE pbClaimBlob, DWORD cbClaimBlob, DWORD *pcbResult, DWORD dwFlags) {
  (void)hSubjectKey; (void)hAuthorityKey; (void)dwClaimType; (void)pParameterList;
  (void)pbClaimBlob; (void)cbClaimBlob; (void)dwFlags;
  if (pcbResult) *pcbResult = 0;
  return NTE_NOT_SUPPORTED;
}
