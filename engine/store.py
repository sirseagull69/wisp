"""Speicher für Wisp: Einstellungen, Log und Statistik als JSON in %APPDATA%\\Wisp."""
import json
import os
import threading
import time
from pathlib import Path


def data_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    d = Path(base) / "Wisp"
    d.mkdir(parents=True, exist_ok=True)
    return d


DEFAULT = {
    "settings": {
        "realtime": True,          # Echtzeitschutz (Download-Wache)
        "behavior": True,          # Verhaltens-Wächter (Köder-Dateien, gefährliche Befehle)
        "autostart_watch": True,   # Autostart-Wache
        "ai": True,                # KI-Modell nutzen, wenn vorhanden
        "auto_quarantine": True,   # Funde direkt einsperren
        "threshold": 0.70,         # ab diesem Score gilt etwas als gefährlich
        "watch_dirs": [],          # leer = Downloads + Desktop
        "exclude_dirs": [],        # diese Ordner überspringt Wisp
        "allow": [],               # erlaubte Dateien: {"hash","file","ts"}
        "abuse_key": "",           # kostenloser Key von auth.abuse.ch fürs Signatur-Update
    },
    "stats": {"files_checked": 0, "threats_total": 0, "last_scan": None,
              "last_infection_ts": None, "deleted": 0, "restored": 0},
    "log": [],                     # neueste zuerst, max 300
    "scans": [],                   # Scan-Verlauf, max 50
    "autostart_baseline": [],
    "daily": {},                   # "2026-12-10": {"files": n, "threats": n}
}


class Store:
    def __init__(self):
        self.path = data_dir() / "wisp.json"
        self.lock = threading.Lock()
        self.data = json.loads(json.dumps(DEFAULT))
        if self.path.exists():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
                for k, v in saved.items():
                    if isinstance(v, dict) and isinstance(self.data.get(k), dict):
                        self.data[k].update(v)
                    else:
                        self.data[k] = v
            except Exception:
                pass

    def save(self):
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            tmp.replace(self.path)

    def log(self, text, kind="ok"):
        entry = {"ts": time.time(), "text": text, "kind": kind}
        with self.lock:
            self.data["log"].insert(0, entry)
            del self.data["log"][300:]
        self.save()

    def count_file(self, threat=False):
        day = time.strftime("%Y-%m-%d")
        with self.lock:
            s = self.data["stats"]
            s["files_checked"] += 1
            d = self.data["daily"].setdefault(day, {"files": 0, "threats": 0})
            d["files"] += 1
            if threat:
                s["threats_total"] += 1
                s["last_infection_ts"] = time.time()
                d["threats"] += 1
