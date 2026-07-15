@echo off
REM ============================================================================
REM build.bat - Windows build script for COM Proxy DLL
REM ============================================================================
REM
REM Educational purpose: Understanding COM hijacking, DLL proxying,
REM and Windows persistence mechanisms for security research.
REM
REM [WARNING] Use only in authorized environments for legitimate
REM security auditing, penetration testing, or educational purposes.
REM Unauthorized use may violate computer crime laws.
REM
REM Usage:
REM   build.bat              - Build with MSVC (both x86 and x64)
REM   build.bat msvc         - Build with MSVC compiler
REM   build.bat mingw        - Build with MinGW compiler
REM   build.bat clean        - Remove build artifacts
REM   build.bat all          - Build everything
REM
REM Prerequisites:
REM   MSVC: Visual Studio Build Tools or Visual Studio IDE
REM   MinGW: MinGW-w64 installed and in PATH
REM ============================================================================

setlocal enabledelayedexpansion

REM Configuration
set OUTPUT_DIR=build
set SRC_FILE=proxy.c
set DEF_FILE=proxy.def
set HEADER_FILE=proxy.h

REM Colors for output
set "GREEN=[+]"
set "BLUE=[*]"
set "RED=[!]"
set "YELLOW=[?]"

REM Parse command line arguments
set BUILD_TYPE=%1
if "%BUILD_TYPE%"=="" set BUILD_TYPE=all

goto :main

:print_header
echo.
echo ============================================================================
echo COM Proxy DLL Build Script
echo Educational Research Tool - Security Auditing
echo ============================================================================
echo.
goto :eof

:check_msvc
REM Check if MSVC is available
where cl >nul 2>&1
if %errorlevel% neq 0 (
    echo %RED% MSVC compiler (cl.exe) not found in PATH
    echo %YELLOW% Run this from a Visual Studio Developer Command Prompt
    echo %YELLOW% Or add VS tools to PATH
    exit /b 1
)
echo %GREEN% MSVC compiler found: 
cl | findstr /C:"Microsoft" 
goto :eof

:check_mingw
REM Check if MinGW is available
where gcc >nul 2>&1
if %errorlevel% neq 0 (
    echo %RED% MinGW compiler (gcc.exe) not found in PATH
    echo %YELLOW% Install MinGW-w64 and add to PATH
    exit /b 1
)
echo %GREEN% MinGW compiler found: 
gcc --version | findstr /C:"gcc"
goto :eof

:create_output_dir
if not exist "%OUTPUT_DIR%" mkdir "%OUTPUT_DIR%"
goto :eof

:build_msvc_x86
echo %BLUE% Building 32-bit DLL with MSVC...
call cl /LD /nologo /MT /O2 ^
    /D WIN32_LEAN_AND_MEAN ^
    /D _CRT_SECURE_NO_WARNINGS ^
    /D ENABLE_LOGGING=1 ^
    /Fe"%OUTPUT_DIR%\proxy_x86.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    user32.lib shell32.lib shlwapi.lib ^
    /link /OUT:"%OUTPUT_DIR%\proxy_x86.dll"

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_x86.dll
    dir /B "%OUTPUT_DIR%\proxy_x86.dll"
) else (
    echo %RED% Build failed!
    exit /b 1
)
goto :eof

:build_msvc_x64
echo %BLUE% Building 64-bit DLL with MSVC...
call cl /LD /nologo /MT /O2 ^
    /D WIN32_LEAN_AND_MEAN ^
    /D _CRT_SECURE_NO_WARNINGS ^
    /D ENABLE_LOGGING=1 ^
    /Fe"%OUTPUT_DIR%\proxy_x64.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    user32.lib shell32.lib shlwapi.lib ^
    /link /OUT:"%OUTPUT_DIR%\proxy_x64.dll"

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_x64.dll
    dir /B "%OUTPUT_DIR%\proxy_x64.dll"
) else (
    echo %RED% Build failed!
    exit /b 1
)
goto :eof

:build_mingw_x86
echo %BLUE% Building 32-bit DLL with MinGW...
i686-w64-mingw32-gcc -shared -static-libgcc ^
    -Wall -Wextra ^
    -O2 -s ^
    -D WIN32_LEAN_AND_MEAN ^
    -D _CRT_SECURE_NO_WARNINGS ^
    -D ENABLE_LOGGING=1 ^
    -o "%OUTPUT_DIR%\proxy_x86.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    -luser32 -lshell32 -lshlwapi ^
    -Wl,--kill-at

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_x86.dll
) else (
    echo %RED% Build failed!
    exit /b 1
)
goto :eof

:build_mingw_x64
echo %BLUE% Building 64-bit DLL with MinGW...
x86_64-w64-mingw32-gcc -shared -static-libgcc ^
    -Wall -Wextra ^
    -O2 -s ^
    -D WIN32_LEAN_AND_MEAN ^
    -D _CRT_SECURE_NO_WARNINGS ^
    -D ENABLE_LOGGING=1 ^
    -o "%OUTPUT_DIR%\proxy_x64.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    -luser32 -lshell32 -lshlwapi ^
    -Wl,--kill-at

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_x64.dll
) else (
    echo %RED% Build failed!
    exit /b 1
)
goto :eof

:build_messagebox
echo %BLUE% Building with MessageBox payload...
x86_64-w64-mingw32-gcc -shared -static-libgcc ^
    -O2 -s ^
    -D PAYLOAD_TYPE=0 ^
    -D MESSAGEBOX_TITLE=\"COM\ Proxy\ Loaded\" ^
    -D MESSAGEBOX_TEXT=\"Proxy\ DLL\ successfully\ loaded!\" ^
    -o "%OUTPUT_DIR%\proxy_messagebox.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    -luser32 -lshell32 -lshlwapi

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_messagebox.dll
) else (
    echo %RED% Build failed!
)
goto :eof

:build_quiet
echo %BLUE% Building without payload (logging only)...
x86_64-w64-mingw32-gcc -shared -static-libgcc ^
    -O2 -s ^
    -D PAYLOAD_TYPE=2 ^
    -o "%OUTPUT_DIR%\proxy_quiet.dll" ^
    %SRC_FILE% %DEF_FILE% ^
    -luser32 -lshell32 -lshlwapi

if %errorlevel% equ 0 (
    echo %GREEN% Built: %OUTPUT_DIR%\proxy_quiet.dll
) else (
    echo %RED% Build failed!
)
goto :eof

:clean
echo %BLUE% Cleaning build artifacts...
if exist "%OUTPUT_DIR%" rmdir /s /q "%OUTPUT_DIR%"
if exist "*.dll" del /q *.dll
if exist "*.lib" del /q *.lib
if exist "*.exp" del /q *.exp
if exist "*.obj" del /q *.obj
echo %GREEN% Clean complete
goto :eof

:show_info
echo.
echo === Build Information ===
echo Output directory: %OUTPUT_DIR%
echo.
if exist "%OUTPUT_DIR%\proxy_x86.dll" (
    echo 32-bit DLL: %OUTPUT_DIR%\proxy_x86.dll
)
if exist "%OUTPUT_DIR%\proxy_x64.dll" (
    echo 64-bit DLL: %OUTPUT_DIR%\proxy_x64.dll
)
echo.
goto :eof

:show_help
echo COM Proxy DLL Build System
echo.
echo Usage:
echo   build.bat          - Build with detected compiler (both architectures)
echo   build.bat msvc     - Build with MSVC compiler
echo   build.bat mingw    - Build with MinGW compiler
echo   build.bat all      - Build all variants
echo   build.bat clean    - Remove build artifacts
echo   build.bat info     - Show build information
echo.
echo Build Options (modify source or use #defines):
echo   PAYLOAD_TYPE=0  - MessageBox (default)
echo   PAYLOAD_TYPE=1  - Reverse shell stub (educational)
echo   PAYLOAD_TYPE=2  - No payload (logging only)
echo.
echo Prerequisites:
echo   MSVC:   Visual Studio Build Tools (run from Developer Command Prompt)
echo   MinGW:  MinGW-w64 installed and in PATH
echo.
goto :eof

:main
call :print_header

if "%BUILD_TYPE%"=="clean" goto :clean
if "%BUILD_TYPE%"=="info" goto :show_info
if "%BUILD_TYPE%"=="help" goto :show_help
if "%BUILD_TYPE%"=="-h" goto :show_help
if "%BUILD_TYPE%"=="/?" goto :show_help

call :create_output_dir

if "%BUILD_TYPE%"=="msvc" goto :build_msvc
if "%BUILD_TYPE%"=="mingw" goto :build_mingw
if "%BUILD_TYPE%"=="all" goto :build_all
if "%BUILD_TYPE%"=="messagebox" goto :build_messagebox
if "%BUILD_TYPE%"=="quiet" goto :build_quiet

REM Default: try MSVC first, then MinGW
echo %BLUE% Detecting available compilers...
where cl >nul 2>&1 && goto :build_msvc
where x86_64-w64-mingw32-gcc >nul 2>&1 && goto :build_mingw

echo %RED% No supported compiler found!
echo %YELLOW% Install MSVC Build Tools or MinGW-w64
goto :show_help

:build_msvc
call :check_msvc
call :build_msvc_x86
call :build_msvc_x64
call :show_info
goto :end

:build_mingw
call :check_mingw
call :build_mingw_x86
call :build_mingw_x64
call :show_info
goto :end

:build_all
echo %BLUE% Building all variants...
where cl >nul 2>&1 && call :build_msvc || call :build_mingw
call :build_messagebox
call :build_quiet
call :show_info
goto :end

:end
echo.
echo %GREEN% Build script completed
echo.
exit /b 0
