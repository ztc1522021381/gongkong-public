@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" tools\setup_embedded_toolchain.py --status %*
) else (
    python tools\setup_embedded_toolchain.py --status %*
)
set "EC=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %EC%
