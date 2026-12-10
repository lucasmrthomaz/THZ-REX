@echo off
setlocal
set "PLUGIN_DIR=%~dp0.."
set "VENV_PY=%PLUGIN_DIR%\.venv\Scripts\python.exe"
if exist "%VENV_PY%" (
  "%VENV_PY%" -m thz_rex.cli hook %*
) else (
  python -m thz_rex.cli hook %*
)
