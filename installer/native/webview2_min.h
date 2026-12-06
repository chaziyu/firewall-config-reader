#pragma once

#include <windows.h>
#include <unknwn.h>

struct ICoreWebView2;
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

struct ICoreWebView2 : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE get_Settings(IUnknown** settings) = 0;              // slot 3
    virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR* uri) = 0;                        // slot 4
    virtual HRESULT STDMETHODCALLTYPE Navigate(LPCWSTR uri) = 0;                          // slot 5
    virtual HRESULT STDMETHODCALLTYPE NavigateToString(LPCWSTR htmlContent) = 0;          // slot 6
};

typedef HRESULT(STDAPICALLTYPE* PFN_CreateCoreWebView2EnvironmentWithOptions)(
    LPCWSTR browserExecutableFolder,
    LPCWSTR userDataFolder,
    IUnknown* environmentOptions,
    ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler* environmentCreatedHandler);
