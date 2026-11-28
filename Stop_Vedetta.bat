@echo off
rem ==============================================================================
rem VEDETTA PRO - WINDOWS SERVICE STOPPER
rem ==============================================================================

set "PORT=7788"
echo [*] Stopping Vedetta SOC Service on port %PORT%...

for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":%PORT% "') do (
    taskkill /F /PID %%a >nul 2>&1
)

if exist ".netscan_data\vedetta.pid" (
    del /f /q ".netscan_data\vedetta.pid" >nul 2>&1
)

echo [OK] Vedetta SOC Service has been stopped.
timeout /t 1 /nobreak >nul
