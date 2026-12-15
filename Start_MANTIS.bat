@echo off
title MANTIS (keep this window open)
cd /d "%~dp0"
echo Starting MANTIS... keep this window open while you use it.
echo Close this window to stop MANTIS.
for /f "usebackq delims=" %%i in (`wsl.exe wslpath -a "%~dp0."`) do set "MDIR=%%i"
if not defined MDIR (
  echo Could not reach WSL. Install it first: open PowerShell as admin and run  wsl --install
  pause
  exit /b 1
)
wsl.exe -e python3 "%MDIR%/mantis.py"
echo.
echo MANTIS stopped. If you see an error above, please open an issue on GitHub with a screenshot.
pause
