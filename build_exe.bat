@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt
python -m pip install --upgrade pyinstaller
python -m PyInstaller --noconsole --onefile --name CyberAI --add-data "model;model" --collect-all phonenumbers main.py
echo.
echo Done. Your program: dist\CyberAI.exe
pause
