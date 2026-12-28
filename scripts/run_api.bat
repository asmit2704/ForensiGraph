@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\activate.bat" (
  echo ERROR: .venv not found. Create/activate the project virtual environment first.
  exit /b 1
)
call ".venv\Scripts\activate.bat"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
endlocal
