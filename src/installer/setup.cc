// Win7 setup worker for Chromium's mini_installer. Uses the native cabinet
// decoder so the target machine needs neither an archive tool nor a runtime.
#include <windows.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <tlhelp32.h>
#include <string>
#include "payload.h"

using std::wstring;

namespace {
const wchar_t kName[] = L"Google Chrome";
const wchar_t kProgId[] = L"ChromeHTML";
const wchar_t kRegistered[] = L"Software\\RegisteredApplications";
const wchar_t* const kSchemes[] = {L"http", L"https"};
const wchar_t* const kExtensions[] = {L".htm", L".html", L".shtml", L".xhtml"};
const wstring kClient = L"Software\\Clients\\StartMenuInternet\\Google Chrome";
const wstring kClass = L"Software\\Classes\\ChromeHTML";
const wstring kAppPath = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe";
const wstring kUninstall = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Google Chrome";
const wstring kElevationService = L"GoogleChromeElevationService";
const wstring kElevationDisplay = L"Google Chrome Elevation Service";
const wstring kElevationClsid = L"{708860E0-F641-4611-8895-7D867DD3675B}";
const wstring kElevationIid = L"{1BF5208B-295F-4992-B5F4-3A9BB6494838}";
const wstring kOleAutomationMarshaler = L"{00020424-0000-0000-C000-000000000046}";
const wstring kChromeAppGuid = L"{8A69D345-D564-463c-AFF1-A69D9E530F96}";

void Check(bool success) {
    if (!success) {
        DWORD error = GetLastError();
        throw error ? error : ERROR_GEN_FAILURE;
    }
}

void CheckStatus(LONG status) {
    if (status != ERROR_SUCCESS)
        throw static_cast<DWORD>(status);
}

wstring ShellFolderPath(int id) {
    wchar_t path[MAX_PATH];
    Check(SUCCEEDED(SHGetFolderPathW(nullptr, id, nullptr, SHGFP_TYPE_CURRENT, path)));
    return path;
}

wstring Self() {
    wchar_t path[MAX_PATH];
    DWORD size = GetModuleFileNameW(nullptr, path, MAX_PATH);
    Check(size && size < MAX_PATH);
    return path;
}

void MakeDir(const wstring& dir) {
    int result = SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    if (result != ERROR_ALREADY_EXISTS)
        CheckStatus(result);
}

void RemoveTree(const wstring& path) {
    wstring paths = path;
    paths.push_back(0);
    SHFILEOPSTRUCTW op{};
    op.wFunc = FO_DELETE;
    op.pFrom = paths.c_str();
    op.fFlags = FOF_NO_UI | FOF_NOCONFIRMMKDIR;
    CheckStatus(SHFileOperationW(&op));
}

void Set(const wstring& key, const wchar_t* name, const wstring& value) {
    CheckStatus(RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.c_str(), name, REG_SZ,
                               value.c_str(), (value.size() + 1) * sizeof(wchar_t)));
}

void SetDword(const wstring& key, const wchar_t* name, DWORD value) {
    CheckStatus(RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.c_str(), name, REG_DWORD,
                               &value, sizeof(value)));
}

void SetView(const wstring& key, const wchar_t* name, const wstring& value, REGSAM view) {
    HKEY handle = nullptr;
    CheckStatus(RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, nullptr, 0,
                                KEY_SET_VALUE | view, nullptr, &handle, nullptr));
    LONG status = RegSetValueExW(handle, name, 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(value.c_str()),
                                 (value.size() + 1) * sizeof(wchar_t));
    RegCloseKey(handle);
    CheckStatus(status);
}

void RegisterElevationService(const wstring& app) {
    const wstring service_exe = app + L"\\" + kVersion + L"\\elevation_service.exe";
    if (!PathFileExistsW(service_exe.c_str()))
        throw static_cast<DWORD>(ERROR_FILE_NOT_FOUND);

    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr,
                                       SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    Check(manager != nullptr);
    SC_HANDLE service = OpenServiceW(manager, kElevationService.c_str(),
                                     SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_START);
    const wstring binary = L"\"" + service_exe + L"\"";
    const wchar_t dependencies[] = L"RPCSS\0";
    if (service) {
        Check(ChangeServiceConfigW(service, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, binary.c_str(), nullptr, nullptr,
                                   dependencies, nullptr, nullptr, kElevationDisplay.c_str()));
    } else {
        service = CreateServiceW(manager, kElevationService.c_str(), kElevationDisplay.c_str(),
                                 SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_START,
                                 SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                 SERVICE_ERROR_NORMAL, binary.c_str(), nullptr, nullptr,
                                 dependencies, nullptr, nullptr);
        if (!service) {
            DWORD error = GetLastError();
            CloseServiceHandle(manager);
            throw error;
        }
    }
    SERVICE_DESCRIPTION description{
        const_cast<wchar_t*>(L"Provides privileged operations for Google Chrome.")};
    ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &description);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);

    const wstring classes = L"Software\\Classes\\";
    Set(classes + L"CLSID\\" + kElevationClsid, L"AppID", kElevationClsid);
    Set(classes + L"AppID\\" + kElevationClsid, L"LocalService", kElevationService);
    for (REGSAM view : {static_cast<REGSAM>(0), static_cast<REGSAM>(KEY_WOW64_32KEY)}) {
        const wstring interface_key = classes + L"Interface\\" + kElevationIid;
        SetView(interface_key, nullptr, L"Interface " + kElevationIid, view);
        SetView(interface_key + L"\\ProxyStubClsid32", nullptr, kOleAutomationMarshaler, view);
        SetView(interface_key + L"\\TypeLib", nullptr, kElevationIid, view);
        SetView(interface_key + L"\\TypeLib", L"Version", L"1.0", view);
    }
    const wstring typelib = classes + L"TypeLib\\" + kElevationIid + L"\\1.0";
    Set(typelib, nullptr, L"TypeLib for Interface " + kElevationIid);
    Set(typelib + L"\\0\\win32", nullptr, service_exe);
    Set(typelib + L"\\0\\win64", nullptr, service_exe);
    Set(L"Software\\Google\\Update\\ClientState\\" + kChromeAppGuid,
        kElevationService.c_str(), kElevationService);
}

void UnregisterElevationService() {
    if (SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE service = OpenServiceW(manager, kElevationService.c_str(),
                                             SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)) {
            SERVICE_STATUS status{};
            ControlService(service, SERVICE_CONTROL_STOP, &status);
            for (int i = 0; i < 20; ++i) {
                if (!QueryServiceStatus(service, &status) || status.dwCurrentState == SERVICE_STOPPED)
                    break;
                Sleep(100);
            }
            DeleteService(service);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
    const wstring classes = L"Software\\Classes\\";
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (classes + L"CLSID\\" + kElevationClsid).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (classes + L"AppID\\" + kElevationClsid).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (classes + L"Interface\\" + kElevationIid).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (classes + L"TypeLib\\" + kElevationIid).c_str());
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      (L"Software\\Google\\Update\\ClientState\\" + kChromeAppGuid).c_str(),
                      0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
        RegDeleteValueW(key, kElevationService.c_str());
        RegCloseKey(key);
    }
}


// P1-5: upgrades must not race a running browser: replacing binaries under a
// live chrome.exe leaves renderers on mixed DLL generations. Poll the
// process list until every chrome.exe has exited (bounded so a hung process
// fails the install cleanly rather than deadlocking it).
bool ChromeRunning() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return false;
    PROCESSENTRY32W entry{sizeof(entry)};
    bool found = false;
    if (Process32FirstW(snap, &entry)) {
        do {
            if (!_wcsicmp(entry.szExeFile, L"chrome.exe")) {
                found = true;
                break;
            }
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return found;
}

void WaitForChromeExit() {
    for (int i = 0; i < 240 && ChromeRunning(); ++i)
        Sleep(500);
    if (ChromeRunning())
        throw static_cast<DWORD>(ERROR_BUSY);
}

void StopElevationService() {
    if (SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE service = OpenServiceW(manager, kElevationService.c_str(),
                                             SERVICE_STOP | SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS status{};
            ControlService(service, SERVICE_CONTROL_STOP, &status);
            for (int i = 0; i < 60; ++i) {
                if (!QueryServiceStatus(service, &status) ||
                    status.dwCurrentState == SERVICE_STOPPED)
                    break;
                Sleep(500);
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
    }
}

// Win7's default 30s SCM pipe timeout loses races against slow mechanical
// disks (Error 1053), which in turn breaks OSCrypt v20 startup. Raise the
// floor to 120s; never lower an admin-configured value.
void RaiseServicePipeTimeout() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control", 0,
                      KEY_QUERY_VALUE | KEY_SET_VALUE, &key) != ERROR_SUCCESS)
        return;
    DWORD value = 0, size = sizeof(value), type = 0;
    bool write = true;
    if (RegQueryValueExW(key, L"ServicesPipeTimeout", nullptr, &type,
                         reinterpret_cast<BYTE*>(&value), &size) == ERROR_SUCCESS &&
        type == REG_DWORD && value >= 120000)
        write = false;
    if (write) {
        DWORD want = 120000;
        RegSetValueExW(key, L"ServicesPipeTimeout", 0, REG_DWORD,
                       reinterpret_cast<const BYTE*>(&want), sizeof(want));
    }
    RegCloseKey(key);
}

void Shortcut(const wstring& path, const wstring& exe) {
    IShellLinkW* link = nullptr;
    Check(SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                     IID_PPV_ARGS(&link))));
    IPersistFile* file = nullptr;
    HRESULT hr = link->SetPath(exe.c_str());
    if (SUCCEEDED(hr))
        hr = link->QueryInterface(IID_PPV_ARGS(&file));
    if (SUCCEEDED(hr)) {
        hr = file->Save(path.c_str(), TRUE);
        file->Release();
    }
    link->Release();
    Check(SUCCEEDED(hr));
}

wstring LinkPath(int id) {
    return ShellFolderPath(id) + L"\\" + kName + L".lnk";
}

void Register(const wstring& app) {
    const wstring exe = app + L"\\chrome.exe";
    const wstring icon = L"\"" + exe + L"\",0";
    const wstring command = L"\"" + exe + L"\"";
    const wstring caps = kClient + L"\\Capabilities";
    RegisterElevationService(app);
    Set(kClient, nullptr, kName);
    Set(kClient + L"\\DefaultIcon", nullptr, icon);
    Set(kClient + L"\\shell\\open\\command", nullptr, command);
    Set(caps, L"ApplicationName", kName);
    Set(caps, L"ApplicationDescription", L"Access the web with Google Chrome.");
    Set(caps, L"ApplicationIcon", icon);
    Set(caps + L"\\Startmenu", L"StartMenuInternet", L"chrome.exe");
    for (auto scheme : kSchemes)
        Set(caps + L"\\URLAssociations", scheme, kProgId);
    for (auto ext : kExtensions)
        Set(caps + L"\\FileAssociations", ext, kProgId);
    Set(kClass, nullptr, L"Chrome HTML Document");
    Set(kClass, L"URL Protocol", L"");
    Set(kClass + L"\\DefaultIcon", nullptr, icon);
    Set(kClass + L"\\shell\\open\\command", nullptr, command + L" -- \"%1\"");
    Set(kClass + L"\\Application", L"AppUserModelId", L"Chrome");
    Set(kClass + L"\\Application", L"ApplicationIcon", icon);
    Set(kRegistered, kName, caps);
    Set(kAppPath, nullptr, exe);
    Set(kAppPath, L"Path", app);
    Set(kUninstall, L"DisplayName", kName);
    Set(kUninstall, L"DisplayIcon", icon);
    Set(kUninstall, L"DisplayVersion", kVersion);
    Set(kUninstall, L"Publisher", L"Google LLC");
    Set(kUninstall, L"InstallLocation", app);
    SetDword(kUninstall, L"NoModify", 1);
    SetDword(kUninstall, L"NoRepair", 1);
    Set(kUninstall, L"UninstallString", L"\"" + app + L"\\Installer\\setup.exe\" --uninstall");
    for (int folder : {CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS})
        Shortcut(LinkPath(folder), exe);
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
}

// Win7 continues to use UserChoice even when its ProgID no longer exists.
// Only clear our own choice on uninstall. An upgrade rollback keeps it.
void ClearChoice(const wstring& association) {
    const wstring key = association + L"\\UserChoice";
    wchar_t progid[256];
    DWORD size = sizeof(progid);
    LONG status = RegGetValueW(HKEY_CURRENT_USER, key.c_str(), L"ProgId",
                               RRF_RT_REG_SZ, nullptr, progid, &size);
    if (status == ERROR_SUCCESS && !_wcsicmp(progid, kProgId))
        CheckStatus(RegDeleteKeyW(HKEY_CURRENT_USER, key.c_str()));
}

void Unregister() {
    UnregisterElevationService();
    for (int folder : {CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS})
        DeleteFileW(LinkPath(folder).c_str());
    RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, kRegistered, kName);
    for (auto key : {kClient, kClass, kAppPath, kUninstall})
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.c_str());
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
}

struct Extraction {
    wstring root;
    IProgressDialog* dialog;
    DWORD count = 0;
    DWORD error = 0;
};

UINT CALLBACK ExtractFile(void* context, UINT message, UINT_PTR first, UINT_PTR) {
    auto& state = *static_cast<Extraction*>(context);
    if (message == SPFILENOTIFY_FILEEXTRACTED) {
        state.error = reinterpret_cast<FILEPATHS_W*>(first)->Win32Error;
        return state.error;
    }
    if (message == SPFILENOTIFY_NEEDNEWCABINET)
        return ERROR_INVALID_DATA;
    if (message != SPFILENOTIFY_FILEINCABINET)
        return NO_ERROR;
    auto* info = reinterpret_cast<FILE_IN_CABINET_INFO_W*>(first);
    wstring relative = info->NameInCabinet;
    const wstring target = state.root + L"\\" + relative;
    if (relative.empty() || relative.front() == L'\\' ||
        relative.find_first_of(L":/") != wstring::npos ||
        relative.find(L"..") != wstring::npos || target.size() >= MAX_PATH) {
        state.error = ERROR_INVALID_NAME;
        return FILEOP_ABORT;
    }
    if (state.dialog) {
        if (state.dialog->HasUserCancelled()) {
            state.error = ERROR_CANCELLED;
            return FILEOP_ABORT;
        }
        state.dialog->SetLine(2, relative.c_str(), TRUE, nullptr);
    }
    try {
        MakeDir(target.substr(0, target.rfind(L'\\')));
    } catch (DWORD error) {
        state.error = error;
        return FILEOP_ABORT;
    }
    wcscpy(info->FullTargetName, target.c_str());
    ++state.count;
    return FILEOP_DOIT;
}

// Check the actual staged bytes against the digest built into this worker.
// The original mini_installer path may have changed since setup started.
void VerifyCabinet(HANDLE file, DWORD size) {
    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    Check(mapping != nullptr);
    auto bytes = static_cast<const BYTE*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, size));
    CloseHandle(mapping);
    Check(bytes != nullptr);
    BYTE hash[sizeof(kCabSha256)];
    DWORD length = sizeof(hash);
    BOOL ok = CryptHashCertificate2(L"SHA256", 0, nullptr, bytes, size, hash, &length);
    UnmapViewOfFile(bytes);
    if (!ok || length != sizeof(hash) || memcmp(hash, kCabSha256, sizeof(hash)))
        throw static_cast<DWORD>(ERROR_INVALID_DATA);
}

void Extract(const wstring& source, const wstring& stage, IProgressDialog* dialog) {
    HMODULE module = LoadLibraryExW(source.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
    Check(module != nullptr);
    HRSRC resource = FindResourceW(module, L"CHROME.CAB", L"BN");
    Check(resource != nullptr);
    DWORD size = SizeofResource(module, resource);
    const void* data = LockResource(LoadResource(module, resource));
    Check(data && size);
    const wstring cab = stage + L"\\chrome.cab";
    HANDLE file = CreateFileW(cab.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(file != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    BOOL ok = WriteFile(file, data, size, &written, nullptr);
    FreeLibrary(module);
    try {
        Check(ok && written == size);
        VerifyCabinet(file, size);
    } catch (...) {
        CloseHandle(file);
        throw;
    }
    CloseHandle(file);
    Extraction state{stage, dialog};
    ok = SetupIterateCabinetW(cab.c_str(), 0, ExtractFile, &state);
    CheckStatus(state.error);
    Check(ok && state.count == kFileCount);
    Check(DeleteFileW(cab.c_str()));
    wchar_t system[MAX_PATH];
    Check(GetSystemDirectoryW(system, MAX_PATH) != 0);
    for (auto dest : {stage, stage + L"\\" + kVersion})
        Check(CopyFileW((wstring(system) + L"\\version.dll").c_str(),
                        (dest + L"\\verorig.dll").c_str(), TRUE));
    // bprorig.dll is the machine's own bcryptprimitives.dll under a
    // non-shadowed name: the app-dir bcryptprimitives.dll shim forwards its
    // six CNG interface getters there while implementing ProcessPrng itself.
    // Microsoft's binary is never shipped in the package; it is lifted from
    // the target machine's System32 at install time.
    for (auto dest : {stage, stage + L"\\" + kVersion})
        Check(CopyFileW((wstring(system) + L"\\bcryptprimitives.dll").c_str(),
                        (dest + L"\\bprorig.dll").c_str(), TRUE));
    // No shim is ever mirrored into System32: w7k32 (the proxy kernel32
    // present in every chrome process) preloads every shim from the install
    // tree before sandbox lockdown, so delay-load resolution after lockdown
    // is served from the loaded-module list without touching disk. Older
    // installers did mirror w7*.dll (and, when absent, dcomp/d3d12) into
    // System32; remove those copies now. dcomp.dll/d3d12.dll are deleted
    // only when byte-identical to the shipped shim, since third-party
    // software could legitimately place its own builds there.
    const wstring vdir = stage + L"\\" + kVersion;
    for (auto legacy_name : {L"api-ms-win-core-handle-l1-1-0.dll",
                             L"api-ms-win-core-realtime-l1-1-1.dll",
                             L"api-ms-win-core-synch-l1-2-0.dll",
                             L"api-ms-win-core-winrt-l1-1-0.dll",
                             L"api-ms-win-core-winrt-string-l1-1-0.dll",
                             L"api-ms-win-power-base-l1-1-0.dll",
                             L"api-ms-win-power-setting-l1-1-0.dll",
                             L"api-ms-win-shcore-scaling-l1-1-1.dll"}) {
        // These names exist on no stock Win7 (api sets are Win8+, and the
        // vcredist crt uses api-ms-win-crt-* names), so they can only be
        // leftovers of pre-v23 installers.
        DeleteFileW((wstring(system) + L"\\" + legacy_name).c_str());
    }
    {
        WIN32_FIND_DATAW stale;
        HANDLE scan = FindFirstFileW((wstring(system) + L"\\w7*.dll").c_str(), &stale);
        if (scan != INVALID_HANDLE_VALUE) {
            do {
                if (!(stale.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    DeleteFileW((wstring(system) + L"\\" + stale.cFileName).c_str());
            } while (FindNextFileW(scan, &stale));
            FindClose(scan);
        }
    }
    for (auto name : {L"dcomp.dll", L"d3d12.dll"}) {
        wstring sys_copy = wstring(system) + L"\\" + name;
        wstring new_copy = vdir + L"\\" + name;
        HANDLE a = CreateFileW(sys_copy.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        HANDLE b = CreateFileW(new_copy.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE) {
            DWORD sa = GetFileSize(a, nullptr), sb = GetFileSize(b, nullptr);
            bool same = sa == sb && sa != INVALID_FILE_SIZE;
            if (same) {
                unsigned char ba[4096], bb[4096];
                DWORD ra = 1, rb = 1;
                while (same && ra && rb) {
                    same = ReadFile(a, ba, sizeof(ba), &ra, nullptr) &&
                           ReadFile(b, bb, sizeof(bb), &rb, nullptr) &&
                           ra == rb && memcmp(ba, bb, ra) == 0;
                }
            }
            if (same)
                DeleteFileW(sys_copy.c_str());
        }
        if (a != INVALID_HANDLE_VALUE) CloseHandle(a);
        if (b != INVALID_HANDLE_VALUE) CloseHandle(b);
    }
    MakeDir(stage + L"\\Installer");
    Check(CopyFileW(Self().c_str(), (stage + L"\\Installer\\setup.exe").c_str(), TRUE));
}

void Install(const wstring& root, const wstring& source, IProgressDialog* dialog) {
    const wstring app = root + L"\\Application";
    const wstring stage = root + L"\\Installing";
    const wstring backup = root + L"\\Previous";
    MakeDir(root);
    if (!PathFileExistsW(app.c_str()) && PathFileExistsW(backup.c_str()))
        Check(MoveFileW(backup.c_str(), app.c_str()));
    for (auto dir : {stage, backup})
        if (PathFileExistsW(dir.c_str()))
            RemoveTree(dir);
    Check(CreateDirectoryW(stage.c_str(), nullptr));
    bool existing = PathFileExistsW(app.c_str());
    if (existing) {
        WaitForChromeExit();
        StopElevationService();
    }
    RaiseServicePipeTimeout();
    try {
        Extract(source, stage, dialog);
        if (existing)
            Check(MoveFileW(app.c_str(), backup.c_str()));
        try {
            Check(MoveFileW(stage.c_str(), app.c_str()));
            try {
                Register(app);
            } catch (...) {
                Unregister();
                Check(MoveFileW(app.c_str(), stage.c_str()));
                throw;
            }
        } catch (...) {
            if (existing) {
                Check(MoveFileW(backup.c_str(), app.c_str()));
                Register(app);
            }
            throw;
        }
    } catch (...) {
        if (PathFileExistsW(stage.c_str()))
            RemoveTree(stage);
        throw;
    }
    if (existing)
        RemoveTree(backup);
}

void Uninstall(const wstring& root) {
    const wstring app = root + L"\\Application";
    const wstring worker = app + L"\\Installer\\setup.exe";
    Check(_wcsicmp(Self().c_str(), worker.c_str()) == 0);
    const auto pending = root + L"\\Removing";
    Check(MoveFileW(app.c_str(), pending.c_str()));
    const auto cleanup = root + L"\\cleanup-" + std::to_wstring(GetCurrentProcessId()) + L".exe";
    const auto moved_worker = pending + L"\\Installer\\setup.exe";
    try {
        const wstring urls = L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\";
        const wstring files = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\";
        for (auto scheme : kSchemes)
            ClearChoice(urls + scheme);
        for (auto ext : kExtensions)
            ClearChoice(files + ext);
        Check(MoveFileW(moved_worker.c_str(), cleanup.c_str()));
        if (!MoveFileExW(cleanup.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            DWORD error = GetLastError();
            Check(MoveFileW(cleanup.c_str(), moved_worker.c_str()));
            throw error;
        }
    } catch (...) {
        Check(MoveFileW(pending.c_str(), app.c_str()));
        throw;
    }
    RemoveTree(pending);
    Unregister();
    MoveFileExW(root.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
}
}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool silent = false, uninstall = false;
    wstring source;
    const wstring prefix = L"--mini-installer-path=";
    for (int i = 1; i < argc; ++i) {
        wstring arg(argv[i]);
        if (arg == L"--silent") silent = true;
        if (arg == L"--uninstall") uninstall = true;
        if (arg.starts_with(prefix) && source.empty()) source = arg.substr(prefix.size());
    }
    LocalFree(argv);
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Global\\ChromeSetup");
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS)
        return ERROR_BUSY;

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    IProgressDialog* dialog = nullptr;
    DWORD result = 0;
    try {
        const wstring root = ShellFolderPath(CSIDL_PROGRAM_FILES) + L"\\Google\\Chrome";
        SetCurrentDirectoryW(ShellFolderPath(CSIDL_WINDOWS).c_str());
        if (uninstall) {
            if (silent || MessageBoxW(nullptr, L"Uninstall Google Chrome?",
                                      kName, MB_YESNO | MB_ICONQUESTION) == IDYES)
                Uninstall(root);
        } else {
            if (source.empty()) throw static_cast<DWORD>(ERROR_INVALID_PARAMETER);
            if (!silent && SUCCEEDED(CoCreateInstance(CLSID_ProgressDialog, nullptr,
                                        CLSCTX_INPROC_SERVER, IID_IProgressDialog, reinterpret_cast<void**>(&dialog)))) {
                dialog->SetTitle(kName);
                dialog->SetLine(1, L"Installing Google Chrome…", FALSE, nullptr);
                dialog->StartProgressDialog(nullptr, nullptr, PROGDLG_MARQUEEPROGRESS, nullptr);
            }
            Install(root, source, dialog);
            if (!silent) {
                const auto exe = root + L"\\Application\\chrome.exe";
                ShellExecuteW(nullptr, L"open", L"explorer.exe", (L"\"" + exe + L"\"").c_str(),
                              nullptr, SW_SHOWNORMAL);
            }
        }
    } catch (DWORD error) {
        result = error;
    } catch (...) {
        result = ERROR_GEN_FAILURE;
    }
    if (dialog) {
        dialog->StopProgressDialog();
        dialog->Release();
    }
    if (result && !silent && result != ERROR_CANCELLED) {
        wchar_t message[512]{};
        FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                       nullptr, result, 0, message, 512, nullptr);
        MessageBoxW(nullptr, message, kName, MB_ICONERROR);
    }
    CoUninitialize();
    CloseHandle(mutex);
    return result;
}
