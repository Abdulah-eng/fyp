/**
 * proxy.h - COM Proxy DLL Header
 * 
 * Educational purpose: Understanding COM hijacking, DLL proxying,
 * and Windows persistence mechanisms for security research.
 * 
 * [WARNING] Use only in authorized environments for legitimate
 * security auditing, penetration testing, or educational purposes.
 * Unauthorized use may violate computer crime laws.
 */

#ifndef PROXY_H
#define PROXY_H

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * CONFIGURATION MACROS
 * Modify these values or pass via compiler flags (-DDEFINE=value)
 * ============================================================================ */

/* Payload Configuration */
#ifndef PAYLOAD_TYPE
    #define PAYLOAD_TYPE 0  /* 0=MessageBox, 1=Reverse Shell (stub), 2=None */
#endif

#ifndef MESSAGEBOX_TITLE
    #define MESSAGEBOX_TITLE "COM Proxy Loaded"
#endif

#ifndef MESSAGEBOX_TEXT
    #define MESSAGEBOX_TEXT "Proxy DLL successfully loaded via COM hijacking."
#endif

/* Legitimate DLL Configuration */
#ifndef LEGIT_DLL_PATH
    #define LEGIT_DLL_PATH L"C:\\Windows\\System32\\ole32.dll"
#endif

/* Logging Configuration */
#ifndef ENABLE_LOGGING
    #define ENABLE_LOGGING 1
#endif

#ifndef LOG_FILE_PATH
    #define LOG_FILE_PATH L"%LOCALAPPDATA%\\proxy_dll.log"
#endif

/* Threading Configuration */
#ifndef RUN_PAYLOAD_IN_THREAD
    #define RUN_PAYLOAD_IN_THREAD 1
#endif

/* ============================================================================
 * Type Definitions for Common COM/DLL Exports
 * These are standard signatures for DLL exports we may need to forward
 * ============================================================================ */

typedef HRESULT (STDAPICALLTYPE *PFN_DllCanUnloadNow)(void);
typedef HRESULT (STDAPICALLTYPE *PFN_DllGetClassObject)(REFCLSID rclsid, REFIID riid, LPVOID* ppv);
typedef HRESULT (STDAPICALLTYPE *PFN_DllRegisterServer)(void);
typedef HRESULT (STDAPICALLTYPE *PFN_DllUnregisterServer)(void);

/* Additional common exports */
typedef HRESULT (STDAPICALLTYPE *PFN_DllInstall)(BOOL bInstall, LPCWSTR cmd);
typedef ULONG   (STDAPICALLTYPE *PFN_DllMain)(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);

/* ============================================================================
 * Global State Structure
 * ============================================================================ */

typedef struct {
    HMODULE hLegitDll;
    BOOL    bInitialized;
    BOOL    bPayloadExecuted;
    CRITICAL_SECTION cs;
    
    /* Cached function pointers for Method B (manual forwarding) */
    PFN_DllCanUnloadNow     pfnDllCanUnloadNow;
    PFN_DllGetClassObject   pfnDllGetClassObject;
    PFN_DllRegisterServer   pfnDllRegisterServer;
    PFN_DllUnregisterServer pfnDllUnregisterServer;
    PFN_DllInstall          pfnDllInstall;
} ProxyState;

/* ============================================================================
 * Function Declarations
 * ============================================================================ */

/* Initialization and cleanup */
BOOL ProxyInitialize(void);
VOID ProxyCleanup(void);

/* Payload execution */
BOOL ExecutePayload(void);
DWORD WINAPI PayloadThread(LPVOID lpParam);

/* Logging utilities */
VOID LogMessage(LPCWSTR format, ...);
BOOL ExpandEnvironmentPath(LPCWSTR src, LPWSTR dest, DWORD destSize);

/* DLL export forwarding (Method B - manual trampolines) */
HRESULT STDAPICALLTYPE Proxy_DllCanUnloadNow(void);
HRESULT STDAPICALLTYPE Proxy_DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv);
HRESULT STDAPICALLTYPE Proxy_DllRegisterServer(void);
HRESULT STDAPICALLTYPE Proxy_DllUnregisterServer(void);
HRESULT STDAPICALLTYPE Proxy_DllInstall(BOOL bInstall, LPCWSTR cmd);

/* Utility functions */
BOOL FileExistsW(LPCWSTR path);
LPCWSTR GetLastErrorString(void);

#endif /* PROXY_H */
