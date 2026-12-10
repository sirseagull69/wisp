"""Autostart-Wache: liest Registry-Run-Schlüssel und Autostart-Ordner unter Windows."""
import os
import sys
from pathlib import Path

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def entries() -> list:
    out = []
    if sys.platform != "win32":
        return out
    import winreg
    roots = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for root, sub in RUN_KEYS:
        try:
            with winreg.OpenKey(roots[root], sub) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out.append({"id": f"{root}\\{sub}\\{name}", "name": name, "command": str(value), "where": f"Registry ({root})"})
                    i += 1
        except OSError:
            pass
    folders = [Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
               Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"]
    for d in folders:
        if d.is_dir():
            for f in d.iterdir():
                if f.name.lower() != "desktop.ini":
                    out.append({"id": str(f), "name": f.stem, "command": str(f), "where": "Autostart-Ordner"})
    return out


def exe_from_command(cmd: str):
    """Holt den Programmpfad aus einer Autostart-Befehlszeile."""
    cmd = os.path.expandvars(cmd.strip())
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    low = cmd.lower()
    for ext in (".exe", ".bat", ".cmd", ".vbs", ".js", ".lnk", ".ps1"):
        i = low.find(ext)
        if i != -1:
            return cmd[: i + len(ext)]
    return cmd.split(" ", 1)[0]
