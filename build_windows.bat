@echo off
setlocal
cd /d "%~dp0"
echo [1/5] Checking Python...
py -3.11 --version >nul 2>&1
if errorlevel 1 (
  echo Python 3.11 is required. Install it from python.org and retry.
  pause
  exit /b 1
)
echo [2/5] Installing dependencies...
py -3.11 -m pip install --upgrade pip
if errorlevel 1 goto failed
py -3.11 -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto failed
echo [3/5] Building standalone Windows app...
py -3.11 -m PyInstaller --noconfirm --clean --windowed --onedir --name CyberAI --add-data "assets;assets" --collect-all webview --collect-all clr_loader --collect-all pythonnet --collect-all phonenumbers main.py
if errorlevel 1 goto failed
if not exist "dist\CyberAI\CyberAI.exe" goto failed
echo [4/5] Building installer if Inno Setup 6 is installed...
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" (
  "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" installer\CyberAI.iss
  if errorlevel 1 goto failed
) else if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" (
  "%ProgramFiles%\Inno Setup 6\ISCC.exe" installer\CyberAI.iss
  if errorlevel 1 goto failed
) else (
  echo Inno Setup 6 not found. The app folder is ready in dist\CyberAI.
)
echo [5/5] Done.
echo App: dist\CyberAI\CyberAI.exe
echo Installer, if Inno Setup is installed: dist\CyberAI-Setup.exe
pause
exit /b 0
:failed
echo BUILD FAILED. Review the error above.
pause
exit /b 1
