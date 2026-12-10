@echo off
title Wisp deinstallieren
echo Wisp wird deinstalliert ...
taskkill /im Wisp.exe /f >nul 2>nul
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Wisp /f >nul 2>nul
del "%USERPROFILE%\Desktop\Wisp.lnk" >nul 2>nul
powershell -NoProfile -Command "Remove-Item -ErrorAction SilentlyContinue (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Wisp.lnk'); Remove-Item -ErrorAction SilentlyContinue (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Wisp.lnk')"
echo Programmdateien werden entfernt. Deine Quarantaene und Einstellungen bleiben in %%APPDATA%%\Wisp.
start "" cmd /c "timeout /t 2 >nul & rmdir /s /q "%LOCALAPPDATA%\Programs\Wisp""
