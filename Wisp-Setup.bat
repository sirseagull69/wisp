@echo off
title Wisp Setup
cd /d "%~dp0"
echo.
echo  ===  WISP SETUP  ===
echo.
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY python --version >nul 2>nul && set "PY=python"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe""
if not defined PY (
  echo [1/5] Python fehlt - wird installiert ...
  winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
  if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe""
)
if not defined PY (
  echo Python konnte nicht installiert werden. Bitte von python.org installieren und Setup neu starten.
  pause & exit /b 1
)
echo [2/5] Pakete installieren ...
%PY% -m pip install --upgrade pip -q
%PY% -m pip install -r requirements.txt pyinstaller -q
if errorlevel 1 ( echo FEHLER bei den Paketen. & pause & exit /b 1 )

echo [3/5] Wisp.exe bauen (dauert 1-2 Minuten) ...
%PY% -m PyInstaller --noconfirm --clean --windowed --log-level WARN --icon wisp.ico --name Wisp --add-data "ui;ui" --add-data "signatures.txt;." --add-data "wisp.ico;." --hidden-import pystray._win32 wisp.py
if not exist "dist\Wisp\Wisp.exe" ( echo FEHLER beim Bauen. & pause & exit /b 1 )

echo [4/5] Installieren ...
set "DEST=%LOCALAPPDATA%\Programs\Wisp"
taskkill /im Wisp.exe /f >nul 2>nul
robocopy "dist\Wisp" "%DEST%" /MIR /NFL /NDL /NJH /NJS /NP >nul
copy /y "uninstall.bat" "%DEST%\Deinstallieren.bat" >nul

echo [5/5] Verknuepfungen anlegen ...
powershell -NoProfile -Command "$s=New-Object -ComObject WScript.Shell; foreach($p in @([Environment]::GetFolderPath('Desktop'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'))){ $l=$s.CreateShortcut((Join-Path $p 'Wisp.lnk')); $l.TargetPath='%DEST%\Wisp.exe'; $l.WorkingDirectory='%DEST%'; $l.IconLocation='%DEST%\Wisp.exe,0'; $l.Description='Wisp KI-Antivirus'; $l.Save() }"

echo.
echo  Fertig! Wisp ist installiert (Desktop + Startmenue).
echo.
start "" "%DEST%\Wisp.exe"
timeout /t 4 >nul
