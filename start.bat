@echo off
setlocal
cd /d "%~dp0"
set "VENV_PY=%~dp0.venv\Scripts\python.exe"
set "PYTHON_CMD="

if exist "%VENV_PY%" (
  "%VENV_PY%" -c "import fastapi, psutil, requests, uvicorn" >nul 2>&1
  if not errorlevel 1 goto run_app
  echo The bundled Python environment is missing or incompatible. Rebuilding it...
)

where py >nul 2>&1
if not errorlevel 1 (
  py -3 --version >nul 2>&1
  if not errorlevel 1 set "PYTHON_CMD=py -3"
)

if not defined PYTHON_CMD (
  where python >nul 2>&1
  if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info.major == 3 else 1)" >nul 2>&1
    if not errorlevel 1 set "PYTHON_CMD=python"
  )
)

if not defined PYTHON_CMD goto python_missing

echo Preparing the Python environment...
call %PYTHON_CMD% -m venv --clear ".venv"
if errorlevel 1 goto setup_failed
"%VENV_PY%" -m pip install -r "%~dp0requirements.txt"
if errorlevel 1 goto setup_failed

:run_app
"%VENV_PY%" "%~dp0start.py"
if errorlevel 1 pause
exit /b

:python_missing
echo Python 3 was not found. Install Python 3 on this laptop, then run start.bat again.
echo During installation, enable the option to add Python to PATH.
pause
exit /b 1

:setup_failed
echo Could not prepare Python. Check your internet connection and try again.
pause
exit /b 1
