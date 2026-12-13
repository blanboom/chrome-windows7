// Win7 counterpart of Chromium's chrome_pwa_launcher_main.cc. Only the EXE
// follows the web app into the profile. Resolve our installed browser via the
// machine App Paths entry so this helper needs no application-local DLLs.
#include <windows.h>
#include <string>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR arguments, int) {
    constexpr auto key =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome-win7.exe";
    wchar_t browser[MAX_PATH];
    DWORD size = sizeof(browser);
    LONG status = RegGetValueW(HKEY_LOCAL_MACHINE, key, nullptr, RRF_RT_REG_SZ,
                               nullptr, browser, &size);
    if (status != ERROR_SUCCESS)
        return status;

    std::wstring directory(browser);
    auto slash = directory.rfind(L'\\');
    if (slash == std::wstring::npos)
        return ERROR_BAD_PATHNAME;
    directory.resize(slash);
    std::wstring command = L"\"";
    command += browser;
    command += L"\" --pwa-launcher-version=" CHROME_VERSION L" ";
    command += arguments;

    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(browser, command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                        directory.c_str(), &startup, &process))
        return GetLastError();
    AllowSetForegroundWindow(process.dwProcessId);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
