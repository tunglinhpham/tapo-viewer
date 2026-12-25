@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\pythonw.exe" (
    echo First run: setting up...
    python -m venv .venv || (echo Python is required: https://www.python.org/downloads/ & pause & exit /b 1)
)
".venv\Scripts\python.exe" -c "import av, cv2, sounddevice, winrt.windows.ui.notifications, winrt.windows.data.xml.dom" 2>nul || (
    echo Installing dependencies...
    ".venv\Scripts\python.exe" -m pip install -q -r requirements.txt || (pause & exit /b 1)
)
start "" ".venv\Scripts\pythonw.exe" tapo_viewer.py
