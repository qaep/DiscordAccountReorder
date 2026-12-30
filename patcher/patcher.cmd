@echo off
setlocal
cd /d "%~dp0"

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0patcher_gui.py"
    exit /b 0
)

where py >nul 2>nul
if %errorlevel%==0 (
    start "" py -3 "%~dp0patcher_gui.py"
    exit /b 0
)

where python >nul 2>nul
if %errorlevel%==0 (
    python "%~dp0patcher_gui.py"
    exit /b %errorlevel%
)

echo [ERROR] Python 3 was not found in PATH.
echo Install Python 3 from https://www.python.org/downloads/ (check "Add Python to PATH").
pause
exit /b 1
