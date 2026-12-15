@echo off
title MANTIS tool installer
cd /d "%~dp0"
echo Installing / repairing the tools MANTIS uses. This can take a while the first time.
echo.
for /f "usebackq delims=" %%i in (`wsl.exe wslpath -a "%~dp0."`) do set "MDIR=%%i"
if not defined MDIR (
  echo Could not reach WSL. Install it first: open PowerShell as admin and run  wsl --install
  pause
  exit /b 1
)
wsl.exe -e bash "%MDIR%/setup_tools.sh"
echo.
pause
