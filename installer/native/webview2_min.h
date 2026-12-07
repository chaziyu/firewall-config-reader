#pragma once

#include <windows.h>
#include <unknwn.h>
#include <cstdint>

struct EventRegistrationToken {
    int64_t value;
};

struct ICoreWebView2;
struct ICoreWebView2_4;
struct ICoreWebView2Settings;
struct ICoreWebView2Settings3;
struct ICoreWebView2DownloadStartingEventArgs;
struct ICoreWebView2DownloadStartingEventHandler;
struct ICoreWebView2Environment;
struct ICoreWebView2Controller;
struct ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler;
struct ICoreWebView2CreateCoreWebView2ControllerCompletedHandler;

// {b96d755e-0319-4e92-a296-23436f46a1fc}
static const GUID IID_ICoreWebView2Environment_Min = {
    0xb96d755e, 0x0319, 0x4e92, {0xa2, 0x96, 0x23, 0x43, 0x6f, 0x46, 0xa1, 0xfc}};

// {4d00c0d1-9434-4eb6-8078-8697a560334f}
static const GUID IID_ICoreWebView2Controller_Min = {
    0x4d00c0d1, 0x9434, 0x4eb6, {0x80, 0x78, 0x86, 0x97, 0xa5, 0x60, 0x33, 0x4f}};

// {76eceacb-0462-4d94-ac83-423a6793775e}
static const GUID IID_ICoreWebView2_Min = {
    0x76eceacb, 0x0462, 0x4d94, {0xac, 0x83, 0x42, 0x3a, 0x67, 0x93, 0x77, 0x5e}};

// {20d02d59-6df2-42dc-bd06-f98a694b1302}
static const GUID IID_ICoreWebView2_4_Min = {
    0x20d02d59, 0x6df2, 0x42dc, {0xbd, 0x06, 0xf9, 0x8a, 0x69, 0x4b, 0x13, 0x02}};

// {fdb5ab74-af33-4854-84f0-0a631deb5eba}
static const GUID IID_ICoreWebView2Settings3_Min = {
    0xfdb5ab74, 0xaf33, 0x4854, {0x84, 0xf0, 0x0a, 0x63, 0x1d, 0xeb, 0x5e, 0xba}};

// {e99bbe21-43e9-4544-a732-282764eafa60}
static const GUID IID_ICoreWebView2DownloadStartingEventArgs_Min = {
    0xe99bbe21, 0x43e9, 0x4544, {0xa7, 0x32, 0x28, 0x27, 0x64, 0xea, 0xfa, 0x60}};

// {efedc989-c396-41ca-83f7-07f845a55724}
static const GUID IID_ICoreWebView2DownloadStartingEventHandler_Min = {
    0xefedc989, 0xc396, 0x41ca, {0x83, 0xf7, 0x07, 0xf8, 0x45, 0xa5, 0x57, 0x24}};

// {4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d}
static const GUID IID_ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler_Min = {
    0x4e8a3389, 0xc9d8, 0x4bd2, {0xb6, 0xb5, 0x12, 0x4f, 0xee, 0x6c, 0xc1, 0x4d}};

// {6c4819f3-c9b7-4260-8127-c9f5bde7f68c}
static const GUID IID_ICoreWebView2CreateCoreWebView2ControllerCompletedHandler_Min = {
    0x6c4819f3, 0xc9b7, 0x4260, {0x81, 0x27, 0xc9, 0xf5, 0xbd, 0xe7, 0xf6, 0x8c}};

struct ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Invoke(
        HRESULT errorCode, ICoreWebView2Environment* createdEnvironment) = 0;
};

struct ICoreWebView2CreateCoreWebView2ControllerCompletedHandler : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Invoke(
        HRESULT errorCode, ICoreWebView2Controller* createdController) = 0;
};

struct ICoreWebView2Environment : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE CreateCoreWebView2Controller(
        HWND parentWindow,
        ICoreWebView2CreateCoreWebView2ControllerCompletedHandler* handler) = 0;
};

struct ICoreWebView2Controller : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE get_IsVisible(BOOL* isVisible) = 0;                 // slot 3
    virtual HRESULT STDMETHODCALLTYPE put_IsVisible(BOOL isVisible) = 0;                  // slot 4
    virtual HRESULT STDMETHODCALLTYPE get_Bounds(RECT* bounds) = 0;                       // slot 5
    virtual HRESULT STDMETHODCALLTYPE put_Bounds(RECT bounds) = 0;                        // slot 6
    virtual HRESULT STDMETHODCALLTYPE _pad7() = 0;                                        // get_ZoomFactor
    virtual HRESULT STDMETHODCALLTYPE _pad8() = 0;                                        // put_ZoomFactor
    virtual HRESULT STDMETHODCALLTYPE _pad9() = 0;                                        // add_ZoomFactorChanged
    virtual HRESULT STDMETHODCALLTYPE _pad10() = 0;                                       // remove_ZoomFactorChanged
    virtual HRESULT STDMETHODCALLTYPE _pad11() = 0;                                       // SetBoundsAndZoomFactor
    virtual HRESULT STDMETHODCALLTYPE _pad12() = 0;                                       // MoveFocus
    virtual HRESULT STDMETHODCALLTYPE _pad13() = 0;                                       // add_MoveFocusRequested
    virtual HRESULT STDMETHODCALLTYPE _pad14() = 0;                                       // remove_MoveFocusRequested
    virtual HRESULT STDMETHODCALLTYPE _pad15() = 0;                                       // add_GotFocus
    virtual HRESULT STDMETHODCALLTYPE _pad16() = 0;                                       // remove_GotFocus
    virtual HRESULT STDMETHODCALLTYPE _pad17() = 0;                                       // add_LostFocus
    virtual HRESULT STDMETHODCALLTYPE _pad18() = 0;                                       // remove_LostFocus
    virtual HRESULT STDMETHODCALLTYPE _pad19() = 0;                                       // add_AcceleratorKeyPressed
    virtual HRESULT STDMETHODCALLTYPE _pad20() = 0;                                       // remove_AcceleratorKeyPressed
    virtual HRESULT STDMETHODCALLTYPE _pad21() = 0;                                       // get_ParentWindow
    virtual HRESULT STDMETHODCALLTYPE _pad22() = 0;                                       // put_ParentWindow
    virtual HRESULT STDMETHODCALLTYPE NotifyParentWindowPositionChanged() = 0;            // slot 23
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;                                        // slot 24
    virtual HRESULT STDMETHODCALLTYPE get_CoreWebView2(ICoreWebView2** coreWebView2) = 0; // slot 25
};

struct ICoreWebView2Settings : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE get_IsScriptEnabled(BOOL* isScriptEnabled) = 0;          // slot 3
    virtual HRESULT STDMETHODCALLTYPE put_IsScriptEnabled(BOOL isScriptEnabled) = 0;           // slot 4
    virtual HRESULT STDMETHODCALLTYPE get_IsWebMessageEnabled(BOOL* isWebMessageEnabled) = 0;  // slot 5
    virtual HRESULT STDMETHODCALLTYPE put_IsWebMessageEnabled(BOOL isWebMessageEnabled) = 0;   // slot 6
    virtual HRESULT STDMETHODCALLTYPE get_AreDefaultScriptDialogsEnabled(BOOL* enabled) = 0;   // slot 7
    virtual HRESULT STDMETHODCALLTYPE put_AreDefaultScriptDialogsEnabled(BOOL enabled) = 0;    // slot 8
    virtual HRESULT STDMETHODCALLTYPE get_IsStatusBarEnabled(BOOL* enabled) = 0;               // slot 9
    virtual HRESULT STDMETHODCALLTYPE put_IsStatusBarEnabled(BOOL enabled) = 0;                // slot 10
    virtual HRESULT STDMETHODCALLTYPE get_AreDevToolsEnabled(BOOL* enabled) = 0;               // slot 11
    virtual HRESULT STDMETHODCALLTYPE put_AreDevToolsEnabled(BOOL enabled) = 0;                // slot 12
    virtual HRESULT STDMETHODCALLTYPE get_AreDefaultContextMenusEnabled(BOOL* enabled) = 0;    // slot 13
    virtual HRESULT STDMETHODCALLTYPE put_AreDefaultContextMenusEnabled(BOOL enabled) = 0;     // slot 14
    virtual HRESULT STDMETHODCALLTYPE get_AreHostObjectsAllowed(BOOL* allowed) = 0;            // slot 15
    virtual HRESULT STDMETHODCALLTYPE put_AreHostObjectsAllowed(BOOL allowed) = 0;             // slot 16
    virtual HRESULT STDMETHODCALLTYPE get_IsZoomControlEnabled(BOOL* enabled) = 0;             // slot 17
    virtual HRESULT STDMETHODCALLTYPE put_IsZoomControlEnabled(BOOL enabled) = 0;              // slot 18
    virtual HRESULT STDMETHODCALLTYPE get_IsBuiltInErrorPageEnabled(BOOL* enabled) = 0;        // slot 19
    virtual HRESULT STDMETHODCALLTYPE put_IsBuiltInErrorPageEnabled(BOOL enabled) = 0;         // slot 20
};

struct ICoreWebView2Settings3 : public ICoreWebView2Settings {
    virtual HRESULT STDMETHODCALLTYPE _pad21() = 0;                                            // get_UserAgent
    virtual HRESULT STDMETHODCALLTYPE _pad22() = 0;                                            // put_UserAgent
    virtual HRESULT STDMETHODCALLTYPE get_AreBrowserAcceleratorKeysEnabled(BOOL* enabled) = 0; // slot 23
    virtual HRESULT STDMETHODCALLTYPE put_AreBrowserAcceleratorKeysEnabled(BOOL enabled) = 0;  // slot 24
};

struct ICoreWebView2DownloadStartingEventArgs : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE get_DownloadOperation(IUnknown** downloadOperation) = 0; // slot 3
    virtual HRESULT STDMETHODCALLTYPE get_Cancel(BOOL* cancel) = 0;                            // slot 4
    virtual HRESULT STDMETHODCALLTYPE put_Cancel(BOOL cancel) = 0;                             // slot 5
    virtual HRESULT STDMETHODCALLTYPE get_ResultFilePath(LPWSTR* resultFilePath) = 0;          // slot 6
    virtual HRESULT STDMETHODCALLTYPE put_ResultFilePath(LPCWSTR resultFilePath) = 0;          // slot 7
    virtual HRESULT STDMETHODCALLTYPE get_Handled(BOOL* handled) = 0;                          // slot 8
    virtual HRESULT STDMETHODCALLTYPE put_Handled(BOOL handled) = 0;                           // slot 9
    virtual HRESULT STDMETHODCALLTYPE GetDeferral(IUnknown** deferral) = 0;                    // slot 10
};

struct ICoreWebView2DownloadStartingEventHandler : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Invoke(
        ICoreWebView2* sender, ICoreWebView2DownloadStartingEventArgs* args) = 0;              // slot 3
};

struct ICoreWebView2 : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE get_Settings(ICoreWebView2Settings** settings) = 0; // slot 3
    virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR* uri) = 0;                        // slot 4
    virtual HRESULT STDMETHODCALLTYPE Navigate(LPCWSTR uri) = 0;                          // slot 5
    virtual HRESULT STDMETHODCALLTYPE NavigateToString(LPCWSTR htmlContent) = 0;          // slot 6
};

struct ICoreWebView2_4 : public ICoreWebView2 {
    // Remaining ICoreWebView2 slots 7..60 (54 methods)
    virtual HRESULT STDMETHODCALLTYPE _pad7() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad8() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad9() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad10() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad11() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad12() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad13() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad14() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad15() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad16() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad17() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad18() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad19() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad20() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad21() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad22() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad23() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad24() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad25() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad26() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad27() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad28() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad29() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad30() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad31() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad32() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad33() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad34() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad35() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad36() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad37() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad38() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad39() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad40() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad41() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad42() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad43() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad44() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad45() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad46() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad47() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad48() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad49() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad50() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad51() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad52() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad53() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad54() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad55() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad56() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad57() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad58() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad59() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad60() = 0;
    // ICoreWebView2_2 slots 61..67 (7 methods)
    virtual HRESULT STDMETHODCALLTYPE _pad61() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad62() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad63() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad64() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad65() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad66() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad67() = 0;
    // ICoreWebView2_3 slots 68..72 (5 methods)
    virtual HRESULT STDMETHODCALLTYPE _pad68() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad69() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad70() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad71() = 0;
    virtual HRESULT STDMETHODCALLTYPE _pad72() = 0;
    // ICoreWebView2_4 slots 73..76 (4 methods)
    virtual HRESULT STDMETHODCALLTYPE _pad73() = 0; // add_FrameCreated
    virtual HRESULT STDMETHODCALLTYPE _pad74() = 0; // remove_FrameCreated
    virtual HRESULT STDMETHODCALLTYPE add_DownloadStarting(
        ICoreWebView2DownloadStartingEventHandler* eventHandler,
        EventRegistrationToken* token) = 0;         // slot 75
    virtual HRESULT STDMETHODCALLTYPE remove_DownloadStarting(
        EventRegistrationToken token) = 0;          // slot 76
};

typedef HRESULT(STDAPICALLTYPE* PFN_CreateCoreWebView2EnvironmentWithOptions)(
    LPCWSTR browserExecutableFolder,
    LPCWSTR userDataFolder,
    IUnknown* environmentOptions,
    ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler* environmentCreatedHandler);
