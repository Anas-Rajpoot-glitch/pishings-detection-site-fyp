@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.14 -m venv .venv
  if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements-training.txt
if errorlevel 1 goto fail
echo Ready. Open Start.cmd to launch LinkSentry.
pause
exit /b 0
:fail
echo Setup failed. Check the Python 3.14 installation and the package download connection.
pause
exit /b 1
