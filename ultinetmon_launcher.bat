@echo off
rem ==============================================================================
rem ULTINETMON PRO - WINDOWS SERVICE LAUNCHER
rem ==============================================================================

setlocal enabledelayedexpansion
cd /d "%~dp0"
set "PORT=7788"
set "LOG_DIR=.netscan_data"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"

rem 1. Locate Python 3 binary
set "PYTHON_CMD="
where python >nul 2>&1
if %ERRORLEVEL% equ 0 (
    set "PYTHON_CMD=python"
) else (
    where py >nul 2>&1
    if !ERRORLEVEL! equ 0 (
        set "PYTHON_CMD=py -3"
    )
)

if "%PYTHON_CMD%"=="" (
    echo [ERROR] Python 3 tidak ditemukan di sistem Windows ini.
    echo Silakan install Python 3 dari https://python.org dan centang "Add Python to PATH".
    pause
    exit /b 1
)

rem 2. Run bootstrap validation
echo [*] Running Vedetta Bootstrap Runtime...
%PYTHON_CMD% bootstrap.py >nul 2>&1

rem 3. Check if server is already running on port 7788
netstat -ano | findstr ":%PORT% " >nul 2>&1
if %ERRORLEVEL% equ 0 (
    echo [OK] UltiNetMon SOC is already active on port %PORT%.
    start http://localhost:%PORT%
    exit /b 0
)

rem 4. Launch background server process
echo [*] Starting UltiNetMon SOC Background Service on http://localhost:%PORT% ...
start /B "" %PYTHON_CMD% netscan.py web --port %PORT% > "%LOG_DIR%\vedetta.log" 2>&1

rem 5. Wait up to 5 seconds and open default browser
timeout /t 2 /nobreak >nul
start http://localhost:%PORT%
exit /b 0
