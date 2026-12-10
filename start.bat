@echo off
cd /d "%~dp0"
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
  python --version >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo Python fehlt - bitte zuerst install.bat starten.
  pause
  exit /b
)
%PY% wisp.py
if errorlevel 1 pause
