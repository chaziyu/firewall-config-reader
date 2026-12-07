#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>

#pragma comment(lib, "comdlg32.lib")

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "webview2_min.h"

#define IDI_APPICON 1
#define WM_APP_SERVER_READY   (WM_APP + 1)
#define WM_APP_SERVER_FAILED  (WM_APP + 2)
#define WM_APP_WEBVIEW_FAILED (WM_APP + 3)
#define WM_APP_TRAYICON       (WM_APP + 4)
#define WM_APP_SHOW_WINDOW    (WM_APP + 5)

#define IDM_TRAY_OPEN 1001
#define IDM_TRAY_QUIT 1002
#define TRAY_ICON_ID  1

static const wchar_t* APP_TITLE = L"Firewall Config Reader";
static const wchar_t* APP_CLASS = L"FirewallConfigReaderMainWin";
static const wchar_t* APP_USER_MODEL_ID = L"FirewallConfigReader.DesktopApp";

namespace {

struct AppSettings {
    std::string theme = "dark";
    int window_width = 0;
    int window_height = 0;
    bool window_maximized = false;
    std::map<std::string, std::string> raw_entries;
};

struct AppState {
    HWND hwnd = nullptr;
    HBRUSH bgBrush = nullptr;
    std::wstring exeDir;
    std::wstring url;
    std::wstring loadingHtml;
    std::wstring userDataDir;
    HANDLE hReadyEvent = nullptr;
    HANDLE hServerProcess = nullptr;
    HANDLE hJob = nullptr;
    HMODULE hWebView2Dll = nullptr;
    ICoreWebView2Environment* env = nullptr;
    ICoreWebView2Controller* controller = nullptr;
    ICoreWebView2* webview = nullptr;
    EventRegistrationToken downloadStartingToken{};
    std::atomic<bool> serverReady{false};
    bool fallbackRequested = false;
    bool windowShown = false;
    RECT workArea{0, 0, 1280, 800};
    int lastW = 1088;
    int lastH = 680;
    bool lastMaximized = false;
    HICON hIconSmall = nullptr;
    bool trayAdded = false;
    bool quitting = false;
    HANDLE hSingleInstanceMutex = nullptr;
    AppSettings settings;
};

static AppState g_app;

std::wstring GetEnvVarW(const wchar_t* name) {
    DWORD len = GetEnvironmentVariableW(name, nullptr, 0);
    if (len == 0) return L"";
    std::wstring buf(len, L'\0');
    DWORD written = GetEnvironmentVariableW(name, buf.data(), len);
    if (written == 0) return L"";
    buf.resize(written);
    return buf;
}

std::wstring GetExeDir() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return L".";
        if (len < buf.size() - 1) {
            buf.resize(len);
            break;
        }
        buf.resize(buf.size() * 2);
    }
    size_t pos = buf.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : buf.substr(0, pos);
}

bool FileExistsW(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

void EnsureDirRecursiveW(const std::wstring& path) {
    SHCreateDirectoryExW(nullptr, path.c_str(), nullptr);
}

void EnableDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using PFN_SetDpiCtx = BOOL(WINAPI*)(HANDLE);
        auto fn = reinterpret_cast<PFN_SetDpiCtx>(
            GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
        if (fn && fn(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-4)))) {
            return;
        }
        using PFN_SetDpiAware = BOOL(WINAPI*)();
        auto fnOld = reinterpret_cast<PFN_SetDpiAware>(
            GetProcAddress(user32, "SetProcessDPIAware"));
        if (fnOld) fnOld();
    }
}

void SetAppUserModelId() {
    HMODULE shell32 = GetModuleHandleW(L"shell32.dll");
    if (shell32) {
        using PFN_SetAppId = HRESULT(WINAPI*)(PCWSTR);
        auto fn = reinterpret_cast<PFN_SetAppId>(
            GetProcAddress(shell32, "SetCurrentProcessExplicitAppUserModelID"));
        if (fn) fn(APP_USER_MODEL_ID);
    }
}

RECT GetWorkAreaRect() {
    RECT rc{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &rc, 0) &&
        rc.right > rc.left && rc.bottom > rc.top) {
        return rc;
    }
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    rc.left = 0;
    rc.top = 0;
    rc.right = w > 0 ? w : 1280;
    rc.bottom = h > 0 ? h : 800;
    return rc;
}

void ComputeCenteredGeometry(
    const RECT& workArea, int savedW, int savedH, int& outX, int& outY, int& outW, int& outH) {
    int waW = (std::max)(320L, workArea.right - workArea.left);
    int waH = (std::max)(240L, workArea.bottom - workArea.top);

    int defaultW = (std::max)((std::min)(800, waW), static_cast<int>(waW * 0.85));
    int defaultH = (std::max)((std::min)(600, waH), static_cast<int>(waH * 0.85));

    int w = (savedW > 0) ? savedW : defaultW;
    int h = (savedH > 0) ? savedH : defaultH;

    int minW = (std::min)(800, waW);
    int minH = (std::min)(600, waH);
    w = (std::max)(minW, (std::min)(w, waW));
    h = (std::max)(minH, (std::min)(h, waH));

    outW = w;
    outH = h;
    outX = workArea.left + (waW - w) / 2;
    outY = workArea.top + (waH - h) / 2;
}

std::wstring GetSettingsDir() {
    std::wstring localAppData = GetEnvVarW(L"LOCALAPPDATA");
    if (localAppData.empty()) {
        wchar_t profile[MAX_PATH]{};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, profile))) {
            localAppData = profile;
        } else {
            localAppData = g_app.exeDir;
        }
    }
    return localAppData + L"\\FirewallConfigReader";
}

std::string ReadFileUtf8(const std::wstring& path) {
    HANDLE hFile = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER sz{};
    std::string data;
    if (GetFileSizeEx(hFile, &sz) && sz.QuadPart > 0 && sz.QuadPart < 1024 * 1024) {
        data.resize(static_cast<size_t>(sz.QuadPart));
        DWORD readBytes = 0;
        if (!ReadFile(hFile, data.data(), static_cast<DWORD>(data.size()), &readBytes, nullptr)) {
            data.clear();
        } else {
            data.resize(readBytes);
        }
    }
    CloseHandle(hFile);
    return data;
}

void SkipWs(const std::string& s, size_t& i) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
}

bool ParseJsonStringToken(const std::string& s, size_t& i, std::string& outRaw) {
    if (i >= s.size() || s[i] != '"') return false;
    size_t start = i++;
    while (i < s.size()) {
        char c = s[i++];
        if (c == '\\') {
            if (i < s.size()) ++i;
        } else if (c == '"') {
            outRaw = s.substr(start, i - start);
            return true;
        }
    }
    return false;
}

std::string UnquoteSimple(const std::string& raw) {
    if (raw.size() < 2 || raw.front() != '"' || raw.back() != '"') return raw;
    std::string out;
    for (size_t i = 1; i + 1 < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 2 < raw.size()) {
            out.push_back(raw[++i]);
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

AppSettings LoadSettings() {
    AppSettings st;
    std::wstring path = GetSettingsDir() + L"\\settings.json";
    std::string json = ReadFileUtf8(path);
    if (json.empty()) return st;

    size_t i = 0;
    SkipWs(json, i);
    if (i >= json.size() || json[i] != '{') return st;
    ++i;

    while (i < json.size()) {
        SkipWs(json, i);
        if (i < json.size() && json[i] == '}') break;
        if (i < json.size() && json[i] == ',') {
            ++i;
            continue;
        }
        std::string keyRaw;
        if (!ParseJsonStringToken(json, i, keyRaw)) break;
        std::string key = UnquoteSimple(keyRaw);
        SkipWs(json, i);
        if (i >= json.size() || json[i] != ':') break;
        ++i;
        SkipWs(json, i);
        if (i >= json.size()) break;

        std::string valRaw;
        if (json[i] == '"') {
            if (!ParseJsonStringToken(json, i, valRaw)) break;
        } else {
            size_t start = i;
            while (i < json.size() && json[i] != ',' && json[i] != '}' &&
                   !std::isspace(static_cast<unsigned char>(json[i]))) {
                ++i;
            }
            valRaw = json.substr(start, i - start);
        }
        if (!valRaw.empty()) {
            st.raw_entries[key] = valRaw;
        }
    }

    auto itTheme = st.raw_entries.find("theme");
    if (itTheme != st.raw_entries.end()) {
        std::string t = UnquoteSimple(itTheme->second);
        if (t == "light" || t == "dark") st.theme = t;
    }
    auto parsePositiveInt = [&](const char* k) -> int {
        auto it = st.raw_entries.find(k);
        if (it == st.raw_entries.end()) return 0;
        const std::string& v = it->second;
        if (v.empty() || v == "null") return 0;
        char* end = nullptr;
        long val = std::strtol(v.c_str(), &end, 10);
        if (end && *end == '\0' && val > 0 && val < 32768) {
            return static_cast<int>(val);
        }
        return 0;
    };
    st.window_width = parsePositiveInt("window_width");
    st.window_height = parsePositiveInt("window_height");
    auto itMax = st.raw_entries.find("window_maximized");
    if (itMax != st.raw_entries.end()) {
        st.window_maximized = (itMax->second == "true");
    }
    return st;
}

void SaveWindowSettings(int w, int h, bool maximized) {
    AppSettings latest = LoadSettings();
    latest.raw_entries["window_width"] = std::to_string(w);
    latest.raw_entries["window_height"] = std::to_string(h);
    latest.raw_entries["window_maximized"] = maximized ? "true" : "false";

    // Ensure expected default keys exist if creating fresh settings.json
    if (latest.raw_entries.find("theme") == latest.raw_entries.end())
        latest.raw_entries["theme"] = "null";
    if (latest.raw_entries.find("last_upload_dir") == latest.raw_entries.end())
        latest.raw_entries["last_upload_dir"] = "\"\"";
    if (latest.raw_entries.find("online_lifecycle_checks") == latest.raw_entries.end())
        latest.raw_entries["online_lifecycle_checks"] = "true";

    std::string out = "{\n";
    size_t idx = 0;
    for (const auto& kv : latest.raw_entries) {
        out += "  \"";
        for (char c : kv.first) {
            if (c == '"' || c == '\\') out.push_back('\\');
            out.push_back(c);
        }
        out += "\": ";
        out += kv.second;
        if (++idx < latest.raw_entries.size()) out += ",";
        out += "\n";
    }
    out += "}\n";

    std::wstring dir = GetSettingsDir();
    EnsureDirRecursiveW(dir);
    std::wstring tmpPath = dir + L"\\.settings-" + std::to_wstring(GetCurrentProcessId()) + L".tmp";
    std::wstring dstPath = dir + L"\\settings.json";

    HANDLE hFile = CreateFileW(
        tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, out.data(), static_cast<DWORD>(out.size()), &written, nullptr);
    CloseHandle(hFile);
    if (ok && written == out.size()) {
        if (!MoveFileExW(tmpPath.c_str(), dstPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            DeleteFileW(tmpPath.c_str());
        }
    } else {
        DeleteFileW(tmpPath.c_str());
    }
}

int FindFreePort() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 8501;
    int port = 8501;
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock != INVALID_SOCKET) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            int len = sizeof(addr);
            if (getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
                port = ntohs(addr.sin_port);
            }
        }
        closesocket(sock);
    }
    WSACleanup();
    return port > 0 ? port : 8501;
}

std::wstring BuildLoadingHtml(bool isLight) {
    const wchar_t* bg = isLight ? L"#efedf7" : L"#101015";
    const wchar_t* fg = isLight ? L"#120f1c" : L"#f3f1ff";
    const wchar_t* muted = isLight ? L"#423c57" : L"#a8a3bd";
    const wchar_t* track = isLight ? L"#dcd6ee" : L"#222230";
    const wchar_t* accent = isLight ? L"#5b35b5" : L"#7551d6";

    std::wstring html = L"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>"
        L"*{box-sizing:border-box;margin:0;padding:0}"
        L"html,body{height:100%;font-family:'Segoe UI',system-ui,sans-serif;"
        L"background:";
    html += bg;
    html += L";color:";
    html += fg;
    html += L";display:flex;align-items:center;justify-content:center;user-select:none}"
        L".box{text-align:center;width:320px}"
        L".title{font-size:20px;font-weight:700;letter-spacing:-0.01em;margin-bottom:8px}"
        L".sub{font-size:13px;color:";
    html += muted;
    html += L";margin-bottom:20px}"
        L".track{width:100%;height:6px;border-radius:999px;background:";
    html += track;
    html += L";overflow:hidden;position:relative}"
        L".bar{position:absolute;top:0;left:0;height:100%;width:38%;border-radius:999px;background:";
    html += accent;
    html += L";animation:slide 1.1s ease-in-out infinite alternate}"
        L"@keyframes slide{from{left:0%}to{left:62%}}"
        L"</style></head><body><div class=\"box\">"
        L"<div class=\"title\">Firewall Config Reader</div>"
        L"<div class=\"sub\">Starting local analysis workspace...</div>"
        L"<div class=\"track\"><div class=\"bar\"></div></div>"
        L"</div></body></html>";
    return html;
}

void ApplyTitleBarTheme(HWND hwnd, bool dark) {
    if (!hwnd) return;
    HMODULE dwmapi = GetModuleHandleW(L"dwmapi.dll");
    if (!dwmapi) {
        dwmapi = LoadLibraryW(L"dwmapi.dll");
    }
    if (!dwmapi) return;
    using PFN_DwmSetWindowAttribute = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto fn = reinterpret_cast<PFN_DwmSetWindowAttribute>(
        GetProcAddress(dwmapi, "DwmSetWindowAttribute"));
    if (!fn) return;
    BOOL useDark = dark ? TRUE : FALSE;
    // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 20H1+), 19 = older Win10 builds
    if (FAILED(fn(hwnd, 20, &useDark, sizeof(useDark)))) {
        fn(hwnd, 19, &useDark, sizeof(useDark));
    }
}

class WebViewDownloadStartingHandler final
    : public ICoreWebView2DownloadStartingEventHandler {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualGUID(riid, IID_IUnknown) ||
            IsEqualGUID(riid, IID_ICoreWebView2DownloadStartingEventHandler_Min)) {
            *ppv = static_cast<ICoreWebView2DownloadStartingEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Invoke(
        ICoreWebView2*, ICoreWebView2DownloadStartingEventArgs* args) override {
        if (!args) return S_OK;
        args->put_Handled(TRUE);

        LPWSTR defaultPath = nullptr;
        wchar_t fileBuf[MAX_PATH * 2]{};
        std::wstring initialDir;
        std::wstring extNoDot;
        if (SUCCEEDED(args->get_ResultFilePath(&defaultPath)) && defaultPath) {
            const wchar_t* slash = wcsrchr(defaultPath, L'\\');
            const wchar_t* fileName = slash ? (slash + 1) : defaultPath;
            if (slash && slash > defaultPath) {
                initialDir.assign(defaultPath, static_cast<size_t>(slash - defaultPath));
            }
            wcsncpy_s(fileBuf, fileName, _TRUNCATE);
            const wchar_t* dot = wcsrchr(fileName, L'.');
            if (dot && dot[1] != L'\0') {
                extNoDot.assign(dot + 1);
                for (wchar_t& ch : extNoDot) {
                    if (ch >= L'A' && ch <= L'Z') {
                        ch = static_cast<wchar_t>(ch - L'A' + L'a');
                    }
                }
            }
            CoTaskMemFree(defaultPath);
        }

        std::wstring filter;
        if (!extNoDot.empty()) {
            std::wstring label;
            std::wstring pattern = L"*." + extNoDot;
            if (extNoDot == L"xlsx") label = L"Excel Workbook (*.xlsx)";
            else if (extNoDot == L"docx") label = L"Word Document (*.docx)";
            else if (extNoDot == L"pdf") label = L"PDF Document (*.pdf)";
            else if (extNoDot == L"csv") label = L"CSV File (*.csv)";
            else if (extNoDot == L"zip") label = L"ZIP Archive (*.zip)";
            else if (extNoDot == L"json") label = L"JSON File (*.json)";
            else if (extNoDot == L"txt") label = L"Text File (*.txt)";
            else if (extNoDot == L"html" || extNoDot == L"htm") {
                label = L"HTML Document (*.html)";
                pattern = L"*.html;*.htm";
            } else if (extNoDot == L"xml") label = L"XML File (*.xml)";
            else {
                std::wstring upperExt = extNoDot;
                for (wchar_t& ch : upperExt) {
                    if (ch >= L'a' && ch <= L'z') {
                        ch = static_cast<wchar_t>(ch - L'a' + L'A');
                    }
                }
                label = upperExt + L" File (*." + extNoDot + L")";
            }
            filter += label;
            filter.push_back(L'\0');
            filter += pattern;
            filter.push_back(L'\0');
        }
        filter += L"All Files (*.*)";
        filter.push_back(L'\0');
        filter += L"*.*";
        filter.push_back(L'\0');
        filter.push_back(L'\0');

        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = g_app.hwnd;
        ofn.lpstrFilter = filter.c_str();
        ofn.nFilterIndex = 1;
        ofn.lpstrDefExt = extNoDot.empty() ? nullptr : extNoDot.c_str();
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = static_cast<DWORD>(sizeof(fileBuf) / sizeof(fileBuf[0]));
        ofn.lpstrInitialDir = initialDir.empty() ? nullptr : initialDir.c_str();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

        if (GetSaveFileNameW(&ofn)) {
            args->put_ResultFilePath(fileBuf);
        } else {
            args->put_Cancel(TRUE);
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_{1};
};

class WebViewControllerHandler final
    : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualGUID(riid, IID_IUnknown) ||
            IsEqualGUID(riid, IID_ICoreWebView2CreateCoreWebView2ControllerCompletedHandler_Min)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT errorCode, ICoreWebView2Controller* controller) override {
        if (FAILED(errorCode) || !controller) {
            if (g_app.hwnd) PostMessageW(g_app.hwnd, WM_APP_WEBVIEW_FAILED, 0, 0);
            return S_OK;
        }
        controller->AddRef();
        g_app.controller = controller;
        ICoreWebView2* wv = nullptr;
        if (SUCCEEDED(controller->get_CoreWebView2(&wv)) && wv) {
            g_app.webview = wv;
        }
        RECT rc{};
        GetClientRect(g_app.hwnd, &rc);
        controller->put_Bounds(rc);
        controller->put_IsVisible(TRUE);

        if (g_app.webview) {
            ICoreWebView2Settings* settings = nullptr;
            if (SUCCEEDED(g_app.webview->get_Settings(&settings)) && settings) {
                BOOL enableDevTools = (GetEnvVarW(L"FCR_DEVTOOLS") == L"1") ? TRUE : FALSE;
                settings->put_AreDefaultContextMenusEnabled(FALSE);
                settings->put_AreDevToolsEnabled(enableDevTools);
                settings->put_IsStatusBarEnabled(FALSE);
                settings->put_IsZoomControlEnabled(FALSE);
                settings->put_IsBuiltInErrorPageEnabled(FALSE);
                ICoreWebView2Settings3* settings3 = nullptr;
                if (SUCCEEDED(settings->QueryInterface(
                        IID_ICoreWebView2Settings3_Min, reinterpret_cast<void**>(&settings3))) &&
                    settings3) {
                    settings3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
                    settings3->Release();
                }
                settings->Release();
            }
            ICoreWebView2_4* webview4 = nullptr;
            if (SUCCEEDED(g_app.webview->QueryInterface(
                    IID_ICoreWebView2_4_Min, reinterpret_cast<void**>(&webview4))) &&
                webview4) {
                auto* dlHandler = new WebViewDownloadStartingHandler();
                webview4->add_DownloadStarting(dlHandler, &g_app.downloadStartingToken);
                dlHandler->Release();
                webview4->Release();
            }
            if (g_app.serverReady.load()) {
                g_app.webview->Navigate(g_app.url.c_str());
            } else {
                g_app.webview->NavigateToString(g_app.loadingHtml.c_str());
            }
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_{1};
};

class WebViewEnvHandler final
    : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualGUID(riid, IID_IUnknown) ||
            IsEqualGUID(riid, IID_ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler_Min)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT errorCode, ICoreWebView2Environment* env) override {
        if (FAILED(errorCode) || !env || !g_app.hwnd) {
            if (g_app.hwnd) PostMessageW(g_app.hwnd, WM_APP_WEBVIEW_FAILED, 0, 0);
            return S_OK;
        }
        env->AddRef();
        g_app.env = env;
        auto* ctrlHandler = new WebViewControllerHandler();
        HRESULT hr = env->CreateCoreWebView2Controller(g_app.hwnd, ctrlHandler);
        ctrlHandler->Release();
        if (FAILED(hr)) {
            PostMessageW(g_app.hwnd, WM_APP_WEBVIEW_FAILED, 0, 0);
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_{1};
};

bool InitWebView2Async() {
    std::wstring dllPath = g_app.exeDir + L"\\WebView2Loader.dll";
    if (!FileExistsW(dllPath)) {
        dllPath = g_app.exeDir + L"\\_internal\\WebView2Loader.dll";
    }
    g_app.hWebView2Dll = LoadLibraryW(dllPath.c_str());
    if (!g_app.hWebView2Dll) return false;

    auto createEnv = reinterpret_cast<PFN_CreateCoreWebView2EnvironmentWithOptions>(
        GetProcAddress(g_app.hWebView2Dll, "CreateCoreWebView2EnvironmentWithOptions"));
    if (!createEnv) return false;

    EnsureDirRecursiveW(g_app.userDataDir);
    auto* envHandler = new WebViewEnvHandler();
    HRESULT hr = createEnv(nullptr, g_app.userDataDir.c_str(), nullptr, envHandler);
    envHandler->Release();
    return SUCCEEDED(hr);
}

DWORD WINAPI ServerWaiterThread(LPVOID) {
    HANDLE handles[2] = {g_app.hReadyEvent, g_app.hServerProcess};
    DWORD res = WaitForMultipleObjects(2, handles, FALSE, 45000);
    if (res == WAIT_OBJECT_0) {
        g_app.serverReady.store(true);
        if (g_app.hwnd) PostMessageW(g_app.hwnd, WM_APP_SERVER_READY, 0, 0);
    } else {
        if (g_app.hwnd) PostMessageW(g_app.hwnd, WM_APP_SERVER_FAILED, 0, 0);
    }
    return 0;
}

std::wstring FindAppBrowser() {
    const wchar_t* envKeys[] = {L"PROGRAMFILES(X86)", L"PROGRAMFILES", L"LOCALAPPDATA"};
    const wchar_t* relPaths[] = {
        L"\\Microsoft\\Edge\\Application\\msedge.exe",
        L"\\Google\\Chrome\\Application\\chrome.exe",
    };
    for (const wchar_t* ek : envKeys) {
        std::wstring root = GetEnvVarW(ek);
        if (root.empty()) continue;
        for (const wchar_t* rel : relPaths) {
            std::wstring candidate = root + rel;
            if (FileExistsW(candidate)) return candidate;
        }
    }
    const wchar_t* names[] = {L"msedge.exe", L"chrome.exe"};
    for (const wchar_t* nm : names) {
        wchar_t buf[MAX_PATH]{};
        if (SearchPathW(nullptr, nm, nullptr, MAX_PATH, buf, nullptr) > 0) {
            return buf;
        }
    }
    return L"";
}

int RunBrowserFallback() {
    if (!g_app.serverReady.load()) {
        HANDLE handles[2] = {g_app.hReadyEvent, g_app.hServerProcess};
        DWORD res = WaitForMultipleObjects(2, handles, FALSE, 45000);
        if (res != WAIT_OBJECT_0) {
            MessageBoxW(
                nullptr,
                L"The local analysis server failed to start within 45 seconds.",
                APP_TITLE,
                MB_OK | MB_ICONERROR);
            return 1;
        }
        g_app.serverReady.store(true);
    }

    std::wstring browser = FindAppBrowser();
    if (browser.empty()) {
        ShellExecuteW(nullptr, L"open", g_app.url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        WaitForSingleObject(g_app.hServerProcess, INFINITE);
        return 0;
    }

    int x = 0, y = 0, w = 1088, h = 680;
    ComputeCenteredGeometry(
        g_app.workArea, g_app.settings.window_width, g_app.settings.window_height, x, y, w, h);
    bool maximized = g_app.settings.window_maximized;

    std::wstring profileDir = GetSettingsDir() + L"\\browser_profile";
    EnsureDirRecursiveW(profileDir);

    std::wstring cmd = L"\"" + browser + L"\" --app=" + g_app.url +
        L" --user-data-dir=\"" + profileDir + L"\"" +
        L" --window-size=" + std::to_wstring(w) + L"," + std::to_wstring(h) +
        L" --window-position=" + std::to_wstring(x) + L"," + std::to_wstring(y) +
        L" --no-first-run --no-default-browser-check";
    if (maximized) cmd += L" --start-maximized";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');
    if (CreateProcessW(
            browser.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, 0,
            nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return 0;
}

void AddTrayIcon(HWND hwnd) {
    if (g_app.trayAdded || !hwnd) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAYICON;
    nid.hIcon = g_app.hIconSmall;
    wcsncpy_s(nid.szTip, APP_TITLE, _TRUNCATE);
    if (Shell_NotifyIconW(NIM_ADD, &nid)) {
        g_app.trayAdded = true;
    }
}

void RemoveTrayIcon(HWND hwnd) {
    if (!g_app.trayAdded || !hwnd) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    g_app.trayAdded = false;
}

void ShowAndFocusMainWindow(HWND hwnd) {
    if (!hwnd) return;
    if (g_app.controller) {
        g_app.controller->put_IsVisible(TRUE);
    }
    if (IsIconic(hwnd)) {
        ShowWindow(hwnd, SW_RESTORE);
    } else {
        ShowWindow(hwnd, g_app.lastMaximized ? SW_SHOWMAXIMIZED : SW_SHOW);
    }
    SetForegroundWindow(hwnd);
}

void ShowTrayMenu(HWND hwnd) {
    HMENU hMenu = CreatePopupMenu();
    if (!hMenu) return;
    AppendMenuW(hMenu, MF_STRING, IDM_TRAY_OPEN, L"Open Firewall Config Reader");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(hMenu, MF_STRING, IDM_TRAY_QUIT, L"Quit");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, nullptr);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(hMenu);
}

void UpdateTrackedGeometry(HWND hwnd) {
    if (IsIconic(hwnd)) return;
    if (IsZoomed(hwnd)) {
        g_app.lastMaximized = true;
        return;
    }
    g_app.lastMaximized = false;
    RECT rc{};
    if (GetWindowRect(hwnd, &rc)) {
        int curW = rc.right - rc.left;
        int curH = rc.bottom - rc.top;
        if (curW >= 400 && curH >= 300) {
            g_app.lastW = curW;
            g_app.lastH = curH;
        }
    }
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        int waW = static_cast<int>(g_app.workArea.right - g_app.workArea.left);
        int waH = static_cast<int>(g_app.workArea.bottom - g_app.workArea.top);
        mmi->ptMinTrackSize.x = (std::min)(800, waW);
        mmi->ptMinTrackSize.y = (std::min)(600, waH);
        return 0;
    }
    case WM_SIZE: {
        if (g_app.controller) {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            g_app.controller->put_Bounds(rc);
        }
        if (g_app.windowShown) {
            UpdateTrackedGeometry(hwnd);
        }
        return 0;
    }
    case WM_MOVE: {
        if (g_app.controller) {
            g_app.controller->NotifyParentWindowPositionChanged();
        }
        return 0;
    }
    case WM_APP_SERVER_READY: {
        g_app.serverReady.store(true);
        if (g_app.webview) {
            g_app.webview->Navigate(g_app.url.c_str());
        }
        return 0;
    }
    case WM_APP_SERVER_FAILED: {
        MessageBoxW(
            hwnd,
            L"The local analysis server failed to start within 45 seconds.",
            APP_TITLE,
            MB_OK | MB_ICONERROR);
        DestroyWindow(hwnd);
        return 0;
    }
    case WM_APP_WEBVIEW_FAILED: {
        g_app.fallbackRequested = true;
        RemoveTrayIcon(hwnd);
        DestroyWindow(hwnd);
        return 0;
    }
    case WM_APP_SHOW_WINDOW: {
        ShowAndFocusMainWindow(hwnd);
        return 0;
    }
    case WM_APP_TRAYICON: {
        UINT evt = LOWORD(lParam);
        if (evt == WM_LBUTTONUP || evt == WM_LBUTTONDBLCLK || evt == 0x0405 /* NIN_BALLOONUSERCLICK */) {
            ShowAndFocusMainWindow(hwnd);
        } else if (evt == WM_RBUTTONUP || evt == WM_CONTEXTMENU) {
            ShowTrayMenu(hwnd);
        }
        return 0;
    }
    case WM_COMMAND: {
        WORD cmdId = LOWORD(wParam);
        if (cmdId == IDM_TRAY_OPEN) {
            ShowAndFocusMainWindow(hwnd);
            return 0;
        }
        if (cmdId == IDM_TRAY_QUIT) {
            g_app.quitting = true;
            RemoveTrayIcon(hwnd);
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    }
    case WM_CLOSE: {
        UpdateTrackedGeometry(hwnd);
        SaveWindowSettings(g_app.lastW, g_app.lastH, g_app.lastMaximized);
        if (!g_app.quitting && !g_app.fallbackRequested && g_app.trayAdded) {
            if (g_app.webview && g_app.serverReady.load()) {
                std::wstring resetUrl = g_app.url + L"/?reset=1";
                g_app.webview->Navigate(resetUrl.c_str());
            }
            if (g_app.controller) {
                g_app.controller->put_IsVisible(FALSE);
            }
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        RemoveTrayIcon(hwnd);
        DestroyWindow(hwnd);
        return 0;
    }
    case WM_ENDSESSION: {
        if (wParam) {
            g_app.quitting = true;
            RemoveTrayIcon(hwnd);
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    }
    case WM_DESTROY: {
        RemoveTrayIcon(hwnd);
        if (g_app.controller) {
            g_app.controller->Close();
            g_app.controller->Release();
            g_app.controller = nullptr;
        }
        if (g_app.webview) {
            g_app.webview->Release();
            g_app.webview = nullptr;
        }
        if (g_app.env) {
            g_app.env->Release();
            g_app.env = nullptr;
        }
        if (!g_app.fallbackRequested && g_app.windowShown) {
            SaveWindowSettings(g_app.lastW, g_app.lastH, g_app.lastMaximized);
        }
        PostQuitMessage(0);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HANDLE CreateKillOnCloseJob() {
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (!hJob) return nullptr;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(hJob);
        return nullptr;
    }
    return hJob;
}

bool SpawnServer(
    const std::wstring& serverExe, const std::wstring& args, bool inheritStdio, HANDLE hJob,
    HANDLE& outProcess) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (inheritStdio) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    }
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + serverExe + L"\" " + args;
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    DWORD flags = CREATE_NO_WINDOW | (hJob ? CREATE_SUSPENDED : 0);
    if (!CreateProcessW(
            serverExe.c_str(), cmdBuf.data(), nullptr, nullptr,
            inheritStdio ? TRUE : FALSE, flags, nullptr, g_app.exeDir.c_str(), &si, &pi)) {
        return false;
    }
    if (hJob) {
        AssignProcessToJobObject(hJob, pi.hProcess);
        ResumeThread(pi.hThread);
    }
    CloseHandle(pi.hThread);
    outProcess = pi.hProcess;
    return true;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    g_app.exeDir = GetExeDir();
    std::wstring serverExe = g_app.exeDir + L"\\fcr_server.exe";
    if (!FileExistsW(serverExe)) {
        MessageBoxW(
            nullptr,
            (L"Could not find backend server executable:\n" + serverExe).c_str(),
            APP_TITLE,
            MB_OK | MB_ICONERROR);
        return 1;
    }

    g_app.hJob = CreateKillOnCloseJob();

    if (GetEnvVarW(L"FW_DESKTOP_SMOKE") == L"1") {
        HANDLE hSmokeProc = nullptr;
        if (!SpawnServer(serverExe, L"--port 8501", true, g_app.hJob, hSmokeProc)) {
            if (g_app.hJob) CloseHandle(g_app.hJob);
            return 1;
        }
        WaitForSingleObject(hSmokeProc, INFINITE);
        DWORD exitCode = 0;
        GetExitCodeProcess(hSmokeProc, &exitCode);
        CloseHandle(hSmokeProc);
        if (g_app.hJob) CloseHandle(g_app.hJob);
        return static_cast<int>(exitCode);
    }

    g_app.hSingleInstanceMutex = CreateMutexW(nullptr, FALSE, L"Local\\FirewallConfigReader_SingleInstance");
    if (g_app.hSingleInstanceMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(APP_CLASS, nullptr);
        if (existing) {
            PostMessageW(existing, WM_APP_SHOW_WINDOW, 0, 0);
            CloseHandle(g_app.hSingleInstanceMutex);
            if (g_app.hJob) CloseHandle(g_app.hJob);
            return 0;
        }
    }

    EnableDpiAwareness();
    SetAppUserModelId();

    g_app.settings = LoadSettings();
    g_app.workArea = GetWorkAreaRect();
    bool isLight = (g_app.settings.theme == "light");
    g_app.loadingHtml = BuildLoadingHtml(isLight);
    g_app.userDataDir = GetSettingsDir() + L"\\webview_data";

    int port = FindFreePort();
    g_app.url = L"http://127.0.0.1:" + std::to_wstring(port);

    std::wstring eventName = L"Local\\FCR_Ready_" + std::to_wstring(GetCurrentProcessId());
    g_app.hReadyEvent = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());

    std::wstring serverArgs = L"--port " + std::to_wstring(port);
    if (g_app.hReadyEvent) {
        serverArgs += L" --ready-event " + eventName;
    }
    if (!SpawnServer(serverExe, serverArgs, false, g_app.hJob, g_app.hServerProcess)) {
        if (g_app.hReadyEvent) CloseHandle(g_app.hReadyEvent);
        if (g_app.hJob) CloseHandle(g_app.hJob);
        MessageBoxW(nullptr, L"Failed to start local analysis server.", APP_TITLE, MB_OK | MB_ICONERROR);
        return 1;
    }

    int x = 0, y = 0, w = 1088, h = 680;
    ComputeCenteredGeometry(
        g_app.workArea, g_app.settings.window_width, g_app.settings.window_height, x, y, w, h);
    g_app.lastW = w;
    g_app.lastH = h;
    g_app.lastMaximized = g_app.settings.window_maximized;

    g_app.bgBrush = CreateSolidBrush(isLight ? RGB(239, 237, 247) : RGB(16, 16, 21));
    HICON hIconBig = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    g_app.hIconSmall = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = hIconBig;
    wc.hIconSm = g_app.hIconSmall;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = g_app.bgBrush;
    wc.lpszClassName = APP_CLASS;
    RegisterClassExW(&wc);

    g_app.hwnd = CreateWindowExW(
        0,
        APP_CLASS,
        APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        x, y, w, h,
        nullptr, nullptr, hInstance, nullptr);

    if (!g_app.hwnd) {
        if (g_app.hServerProcess) CloseHandle(g_app.hServerProcess);
        if (g_app.hReadyEvent) CloseHandle(g_app.hReadyEvent);
        if (g_app.hJob) CloseHandle(g_app.hJob);
        return 1;
    }

    ApplyTitleBarTheme(g_app.hwnd, !isLight);

    ShowWindow(g_app.hwnd, g_app.lastMaximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
    UpdateWindow(g_app.hwnd);
    g_app.windowShown = true;
    AddTrayIcon(g_app.hwnd);

    HANDLE hWaiter = CreateThread(nullptr, 0, ServerWaiterThread, nullptr, 0, nullptr);
    if (hWaiter) CloseHandle(hWaiter);

    HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool wvStarted = InitWebView2Async();
    if (!wvStarted) {
        g_app.fallbackRequested = true;
        DestroyWindow(g_app.hwnd);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    int rc = 0;
    if (g_app.fallbackRequested) {
        rc = RunBrowserFallback();
    }

    if (SUCCEEDED(coHr)) CoUninitialize();
    if (g_app.hWebView2Dll) FreeLibrary(g_app.hWebView2Dll);
    if (g_app.bgBrush) DeleteObject(g_app.bgBrush);
    if (g_app.hServerProcess) CloseHandle(g_app.hServerProcess);
    if (g_app.hReadyEvent) CloseHandle(g_app.hReadyEvent);
    if (g_app.hJob) CloseHandle(g_app.hJob);
    if (g_app.hSingleInstanceMutex) CloseHandle(g_app.hSingleInstanceMutex);
    return rc;
}
