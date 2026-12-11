"""Verhaltens-Wächter: erkennt Schadsoftware an dem, was sie TUT – auch wenn die Datei unbekannt ist.

1. Köder-Dateien: versteckte Dateien in Dokumente/Desktop/Bilder. Fasst ein Programm sie an,
   ist das fast sicher Ransomware → Prozess wird sofort gestoppt.
2. Massen-Änderungen: sehr viele Dateien werden in kurzer Zeit umbenannt/geändert → Ransomware-Verdacht.
3. Gefährliche Befehle: z. B. Windows-Sicherungen löschen, versteckte PowerShell, Downloads per Skript.
"""
import os
import re
import secrets
import sys
import threading
import time
from collections import deque
from pathlib import Path

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

CANARY_NAMES = ["!_wisp_ablage.docx", "~wisp_rechnungen.xlsx", "zz_wisp_fotos.jpg"]
CANARY_TAG = b"WISP-KOEDER "

# (Muster, Grund, kritisch?) – kritisch = Prozess wird beendet
BAD_COMMANDS = [
    (r"vssadmin(\.exe)?\s+delete\s+shadows", "löscht Windows-Schattenkopien (typisch für Ransomware)", True),
    (r"wmic(\.exe)?\s+shadowcopy\s+delete", "löscht Windows-Schattenkopien (typisch für Ransomware)", True),
    (r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", "löscht Windows-Sicherungen", True),
    (r"bcdedit(\.exe)?.*recoveryenabled\s+no", "schaltet die Windows-Wiederherstellung ab", True),
    (r"cipher(\.exe)?\s+/w", "überschreibt freien Speicher (Spuren verwischen)", False),
    (r"powershell.*\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}", "startet verschlüsselte PowerShell-Befehle", False),
    (r"powershell.*-w(indowstyle)?\s+hidden", "startet PowerShell unsichtbar", False),
    (r"(iex|invoke-expression).*(downloadstring|invoke-webrequest|iwr )", "lädt Code aus dem Internet und führt ihn direkt aus", False),
    (r"certutil(\.exe)?.*-urlcache.*http", "missbraucht certutil zum Herunterladen", False),
    (r"reg(\.exe)?\s+add\s+.*currentversion\\run.*(temp|appdata\\local\\temp|downloads)", "trägt ein Programm aus Temp/Downloads in den Autostart ein", False),
    (r"schtasks(\.exe)?\s+/create.*(temp|downloads)", "plant eine Aufgabe für ein Programm aus Temp/Downloads", False),
]
_BAD = [(re.compile(p, re.I), why, crit) for p, why, crit in BAD_COMMANDS]

# Diese Prozesse fassen ständig Dateien an und werden bei Massen-Änderungen nicht beschuldigt
TRUSTED = {"explorer.exe", "svchost.exe", "msmpeng.exe", "searchindexer.exe", "onedrive.exe", "dropbox.exe",
           "system", "wisp.exe", "python.exe", "pythonw.exe", "code.exe", "git.exe", "msiexec.exe",
           "tiworker.exe", "trustedinstaller.exe", "steam.exe", "steamwebhelper.exe", "googledrivefs.exe"}


SYSTEM_PREFIXES = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")


def is_system_path(p) -> bool:
    return bool(p) and str(p).lower().startswith(SYSTEM_PREFIXES)


def check_command(cmdline: str):
    """Gibt (Grund, kritisch) für einen gefährlichen Befehl zurück – oder None."""
    c = " ".join(cmdline.split()) if cmdline else ""
    for rx, why, crit in _BAD:
        if rx.search(c):
            return why, crit
    return None


def user_dirs():
    h = Path.home()
    return [d for d in (h / "Documents", h / "Desktop", h / "Pictures", h / "Downloads") if d.is_dir()]


class BehaviorGuard:
    def __init__(self, core):
        self.core = core
        self.running = False
        self.canaries = {}          # Pfad (lower) -> Inhalt
        self.changes = deque()      # (zeit, pfad) der letzten Datei-Änderungen
        self.io_prev = {}           # pid -> write_bytes
        self.io_delta = {}          # pid -> geschrieben seit letzter Messung
        self.seen_pids = set()
        self.alerted = set()
        self.observer = None
        self.stats = {"processes_checked": 0, "blocked": 0, "alerts": 0}

    # ---------- Köder-Dateien ----------
    def plant_canaries(self):
        for d in user_dirs():
            for name in CANARY_NAMES:
                p = d / name
                try:
                    if not p.exists():
                        p.write_bytes(CANARY_TAG + secrets.token_bytes(2048))
                        if sys.platform == "win32":
                            import ctypes
                            ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x2 | 0x4)  # versteckt + System
                    self.canaries[str(p).lower()] = (str(p), p.read_bytes())
                except Exception:
                    pass
        return len(self.canaries)

    def remove_canaries(self):
        for orig, _ in list(self.canaries.values()):
            try:
                if sys.platform == "win32":
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(orig, 0x80)
                os.remove(orig)
            except Exception:
                pass
        self.canaries.clear()

    def canary_touched(self, path: str) -> bool:
        p = path.lower()
        if p not in self.canaries:
            return False
        try:
            orig, content = self.canaries[p]
            return Path(orig).read_bytes() != content
        except FileNotFoundError:
            return True  # gelöscht oder umbenannt
        except PermissionError:
            return False  # gerade gesperrt – nicht zwingend böse

    # ---------- Start / Stop ----------
    def start(self):
        if self.running or not psutil:
            if not psutil:
                self.core.store.log("Verhaltens-Wächter nicht verfügbar (psutil fehlt)", "warn")
            return
        self.running = True
        n = self.plant_canaries()
        self._start_file_watch()
        threading.Thread(target=self._process_loop, daemon=True).start()
        self.core.store.log(f"Verhaltens-Wächter aktiv · {n} Köder-Dateien ausgelegt", "info")

    def stop(self):
        self.running = False
        if self.observer:
            self.observer.stop()
            self.observer = None

    def _start_file_watch(self):
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except Exception:
            return
        guard = self

        class H(FileSystemEventHandler):
            def on_any_event(self, e):
                if e.is_directory:
                    return
                paths = [e.src_path] + ([e.dest_path] if getattr(e, "dest_path", None) else [])
                for p in paths:
                    if p.lower() in guard.canaries and e.event_type in ("modified", "deleted", "moved"):
                        time.sleep(0.2)
                        if guard.canary_touched(e.src_path):
                            guard.on_ransomware(f"hat eine Köder-Datei verändert ({Path(e.src_path).name})")
                            return
                if e.event_type in ("moved", "deleted"):
                    guard.note_change(e.src_path)

        obs = Observer()
        for d in user_dirs():
            obs.schedule(H(), str(d), recursive=True)
        obs.daemon = True
        obs.start()
        self.observer = obs

    # ---------- Massen-Änderungen ----------
    def note_change(self, path, now=None, window=10, limit=50):
        now = now or time.time()
        self.changes.append((now, path))
        while self.changes and now - self.changes[0][0] > window:
            self.changes.popleft()
        if len(self.changes) >= limit:
            exts = {Path(p).suffix.lower() for _, p in self.changes}
            self.changes.clear()
            self.on_ransomware(f"hat in {window} Sekunden {limit}+ Dateien umbenannt oder gelöscht ({len(exts)} Dateitypen)", sure=False)
            return True
        return False

    # ---------- Prozesse ----------
    def _process_loop(self):
        # Prozesse, die schon vor Wisp liefen, nur merken – nicht beurteilen
        try:
            for pr in psutil.process_iter(["pid"]):
                self.seen_pids.add(pr.info["pid"])
        except Exception:
            pass
        while self.running:
            try:
                self._scan_processes()
            except Exception:
                pass
            time.sleep(2)

    def _scan_processes(self):
        delta = {}
        for pr in psutil.process_iter(["pid", "name", "exe", "cmdline", "create_time"]):
            info = pr.info
            pid = info["pid"]
            try:
                io = pr.io_counters()
                wb = io.write_bytes
                delta[pid] = wb - self.io_prev.get(pid, wb)
                self.io_prev[pid] = wb
            except Exception:
                pass
            if pid in self.seen_pids:
                continue
            self.seen_pids.add(pid)
            self.stats["processes_checked"] += 1
            cmd = " ".join(info.get("cmdline") or [])
            hit = check_command(cmd)
            if hit:
                why, crit = hit
                self.on_bad_process(pr, info, why, crit)
        self.io_delta = delta
        if len(self.seen_pids) > 50000:
            self.seen_pids = set(delta)

    def top_writer(self):
        """Der Prozess, der zuletzt am meisten geschrieben hat (ohne bekannte System-Programme)."""
        best = None
        for pid, d in sorted(self.io_delta.items(), key=lambda x: -x[1]):
            try:
                pr = psutil.Process(pid)
                if pr.name().lower() in TRUSTED or pid == os.getpid():
                    continue
                best = pr
                break
            except Exception:
                continue
        return best

    # ---------- Reaktionen ----------
    def _stop_process(self, pr):
        try:
            pr.kill()
            return True
        except Exception:
            return False

    def _event(self, name, exe, why, threat, score, killed):
        res = {"file": name, "path": exe or name, "verdict": "gefährlich" if score >= 0.7 else "verdächtig", "threat": threat, "score": score,
               "reasons": [f"Das Programm {why}"] + (["Wisp hat den Prozess sofort beendet"] if killed else []),
               "source": "verhalten", "ts": time.time(), "quarantined": None}
        if killed and exe and os.path.isfile(exe) and not is_system_path(exe):
            try:
                from . import quarantine
                res["hash"] = None
                res["quarantined"] = quarantine.put(res)["id"]
                res["reasons"].append("Die Programmdatei wurde in die Quarantäne verschoben")
            except Exception:
                pass
        self.core.store.count_file(threat=True)
        self.core.events.append(res)
        if self.core.on_event:
            try:
                self.core.on_event(res)
            except Exception:
                pass

    def on_ransomware(self, why, sure=True):
        if not self.core.store.data["settings"].get("behavior", True):
            return
        pr = self.top_writer() if psutil else None
        name, exe, killed = "Unbekannter Prozess", None, False
        if pr:
            try:
                name, exe = pr.name(), pr.exe()
            except Exception:
                pass
            # Nur bei Köder-Treffer UND auffällig viel Schreiben wird hart eingegriffen
            if sure and self.io_delta.get(pr.pid, 0) > 512 * 1024 and not is_system_path(exe):
                killed = self._stop_process(pr)
        if (name, why) in self.alerted:
            return
        self.alerted.add((name, why))
        self.stats["blocked"] += int(killed)
        self.stats["alerts"] += 1
        self.core.store.log(f"VERHALTEN: {name} {why} → {'gestoppt' if killed else 'nur gemeldet'}", "bad" if sure else "warn")
        if not sure:      # Massen-Umbenennen ohne Köder-Treffer: nur ins Protokoll, kein Alarmfenster
            return
        self._event(name, exe if killed else None, why, "Ransomware.Verhalten" if sure else "Ransomware.Verdacht",
                    0.98 if sure else 0.65, killed)

    def on_bad_process(self, pr, info, why, critical):
        if not self.core.store.data["settings"].get("behavior", True):
            return
        name, exe = info.get("name") or "?", info.get("exe")
        killed = False
        if critical:
            killed = self._stop_process(pr)
            try:  # der eigentliche Täter ist oft das Programm, das den Befehl gestartet hat
                parent = pr.parent()
                if parent and parent.name().lower() not in TRUSTED and not is_system_path(parent.exe()):
                    name, exe = parent.name(), parent.exe()
                    self._stop_process(parent)
            except Exception:
                pass
        self.stats["blocked"] += int(killed)
        self.stats["alerts"] += 1
        self.core.store.log(f"VERHALTEN: {name} {why}{' → gestoppt' if killed else ''}", "bad" if critical else "warn")
        res_exe = exe if critical else None  # nur bei kritischen Funden wird die Programmdatei eingesperrt
        self._event(name, res_exe, why, "Verhalten.Kritisch" if critical else "Verhalten.Verdacht",
                    0.95 if critical else 0.6, killed)
