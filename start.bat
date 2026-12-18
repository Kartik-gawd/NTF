@echo off
setlocal

:: Fix for drag-and-drop: force the working directory to be the folder where this batch file lives
cd /d "%~dp0"

set "PYTHONPATH=%cd%\src"

echo ========================================================
echo SNSA Project Launcher
echo ========================================================

:: Route based on arguments:
:: - No arguments (double-click): start live Scapy capture + dashboard
:: - File / CLI arguments (drag-and-drop PCAP or flags): forward to launcher.py
if "%~1"=="" (
    echo [*] No PCAP provided. Starting live capture mode...
    python launcher.py --live
) else (
    echo [*] Launching with arguments: %*
    python launcher.py %*
)

set "EXIT_CODE=%ERRORLEVEL%"
if %EXIT_CODE% neq 0 (
    echo.
    echo [!] SNSA exited with error code %EXIT_CODE%.
    echo [!] Review any messages above before closing.
)

endlocal
pause
