@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run Setup.cmd once on this computer.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "import json,urllib.request,sys; r=json.load(urllib.request.urlopen('http://127.0.0.1:8765/api/status',timeout=2)); sys.exit(0 if r.get('ready') is True and r.get('model_version') else 1)" >nul 2>nul
if not errorlevel 1 (
  start "" "http://127.0.0.1:8765/"
  exit /b 0
)
echo Open http://127.0.0.1:8765
echo Press Ctrl+C to stop LinkSentry.
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8765 --no-access-log
if errorlevel 1 pause
