"""Das Herz von Wisp: verbindet Scanner, Quarantäne, Download-Wache und Autostart-Wache."""
import os
import platform
import string
import sys
import json
import threading
from concurrent.futures import ThreadPoolExecutor
import time
from pathlib import Path

from . import autostart, quarantine
from .scanner import Scanner
from .store import Store

SKIP_DIRS = {"$recycle.bin", "system volume information", "windowsapps", "winsxs", "node_modules", ".git"}


def downloads_dir() -> Path:
    return Path.home() / "Downloads"


def default_watch_dirs():
    return [str(p) for p in (Path.home() / "Downloads", Path.home() / "Desktop") if p.is_dir()]


class Core:
    def __init__(self):
        self.store = Store()
        self.scanner = Scanner(use_ai=self.store.data["settings"]["ai"])
        self.scanner.threshold = float(self.store.data["settings"].get("threshold", 0.7))
        self.events = []          # Funde für die Oberfläche (Fund-Fenster)
        self.on_event = None      # wird von wisp.py gesetzt (Windows-Benachrichtigung)
        self.on_scan_done = None  # Benachrichtigung „Scan fertig“
        self.sig_state = {"running": False, "msg": ""}
        self._full_try = 0
        self.autostart_now = []
        from .behavior import BehaviorGuard
        self.behavior = BehaviorGuard(self)
        self.scan_state = {"running": False}
        self._stop = threading.Event()
        self._observer = None
        self.store.log(f"Wisp gestartet · Engine: {self.scanner.engine_name}", "info")
        if self.scanner.ai_error:
            self.store.log(self.scanner.ai_error, "info")

    # ---------- Prüfen einer Datei ----------
    # ---------- Ausnahmen ----------
    def allowed_hashes(self):
        return {a["hash"] for a in self.store.data["settings"]["allow"]}

    def allow(self, res):
        h = res.get("hash")
        if h and h not in self.allowed_hashes():
            self.store.data["settings"]["allow"].append({"hash": h, "file": res.get("file"), "ts": time.time()})
            self.store.save()

    def excluded(self, path) -> bool:
        p = str(path).lower()
        return any(p.startswith(d.lower().rstrip("\\/") ) for d in self.store.data["settings"]["exclude_dirs"])

    def watch_dirs(self):
        return self.store.data["settings"]["watch_dirs"] or default_watch_dirs()

    def check(self, path, source="scan") -> dict:
        return self.finish(self.scanner.scan(path), source)

    def finish(self, res, source="scan") -> dict:
        """Ergebnis einer Prüfung verarbeiten: Ausnahmen, Statistik, Quarantäne, Meldungen."""
        if res.get("hash") and res["hash"] in self.allowed_hashes():
            res["verdict"] = "erlaubt"
            self.store.count_file(False)
            return res
        bad = res["verdict"] == "gefährlich"
        self.store.count_file(threat=bad)
        s = self.store.data["settings"]
        if res["verdict"] in ("gefährlich", "verdächtig"):
            res["source"] = source
            res["ts"] = time.time()
            if bad and s["auto_quarantine"]:
                try:
                    meta = quarantine.put(res)
                    res["quarantined"] = meta["id"]
                    self.store.log(f"{res['file']} → BLOCKIERT ({res['threat']}), Quarantäne", "bad")
                except Exception as e:
                    self.store.log(f"{res['file']} → gefährlich, Quarantäne fehlgeschlagen: {e}", "bad")
            else:
                self.store.log(f"{res['file']} → {res['verdict'].upper()} {res['score']}", "warn")
            if source == "scan":
                # Beim Scan kein Fenster: Funde sammeln, Zusammenfassung am Ende
                self.scan_state.setdefault("findings", []).append(
                    {k: res.get(k) for k in ("file", "path", "verdict", "threat", "score", "reasons", "quarantined", "hash", "size")})
                return res
            self.events.append(res)
            if self.on_event:
                try:
                    self.on_event(res)
                except Exception:
                    pass
        elif source != "scan":
            self.store.log(f"{source} {res['file']} → sauber", "ok")
        return res

    # ---------- Scans ----------
    def targets(self, kind, folder=None):
        if kind == "schnell":
            roots = [downloads_dir(), Path.home() / "Desktop", Path(os.environ.get("TEMP", "/tmp"))]
            roots += [Path(autostart.exe_from_command(e["command"])) for e in autostart.entries()]
        elif kind == "ordner" and folder:
            roots = [Path(folder)]
        elif kind == "datei" and folder:
            return [Path(folder)]
        else:  # voll
            if sys.platform == "win32":
                import ctypes
                roots = []
                for d in string.ascii_uppercase:
                    try:   # nur eingebaute Laufwerke (3), keine Netzlaufwerke/USB-Sticks/CD
                        if ctypes.windll.kernel32.GetDriveTypeW(f"{d}:\\") == 3:
                            roots.append(Path(f"{d}:\\"))
                    except Exception:
                        pass
            else:
                roots = [Path.home()]
        files = []
        for r in roots:
            if r.is_file():
                files.append(r)
                continue
            for dp, dns, fns in os.walk(r):
                dns[:] = [d for d in dns if d.lower() not in SKIP_DIRS and not self.excluded(Path(dp) / d)]
                for fn in fns:
                    p = Path(dp) / fn
                    if self.scanner.wants(p):
                        files.append(p)
                if self.scan_state.get("running"):
                    self.scan_state["phase"] = f"Dateien suchen … {len(files):,}".replace(",", ".")
                    self.scan_state["current"] = dp
                if self._stop.is_set():
                    return files
        return files

    def start_scan(self, kind="schnell", folder=None):
        if self.scan_state.get("running"):
            return False
        self._stop.clear()
        self.scan_state = {"running": True, "kind": kind, "phase": "Dateien suchen …", "done": 0, "total": 0,
                           "threats": 0, "current": "", "started": time.time(), "stream": [], "findings": []}
        threading.Thread(target=self._scan_worker, args=(kind, folder), daemon=True).start()
        return True

    # ---------- Scan-Cache: unveränderte saubere Dateien nicht nochmal prüfen ----------
    def _load_cache(self):
        from .store import data_dir
        self._cache_path = data_dir() / "scan_cache.json"
        try:
            return json.loads(self._cache_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_cache(self, cache):
        try:
            if len(cache) > 300_000:
                cache = dict(list(cache.items())[-300_000:])
            self._cache_path.write_text(json.dumps(cache), encoding="utf-8")
        except Exception:
            pass

    @staticmethod
    def _keep_awake(on):
        """Windows nicht in den Energiesparmodus schicken, solange gescannt wird (Bildschirm darf aus)."""
        try:
            import ctypes
            ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
            ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0))
        except Exception:
            pass

    def _scan_worker(self, kind, folder):
        self._keep_awake(True)
        try:
            self._scan_worker_inner(kind, folder)
        finally:
            self._keep_awake(False)

    def _scan_worker_inner(self, kind, folder):
        st = self.scan_state
        files = self.targets(kind, folder)
        st["total"] = len(files)
        st["phase"] = "Prüfe"
        st["check_started"] = time.time()
        cache = self._load_cache()
        sig_count = len(self.scanner.signatures)
        lock = threading.Lock()

        def record(p, verdict):
            with lock:
                st["done"] += 1
                if verdict in ("gefährlich", "verdächtig"):
                    st["threats"] += 1
                st["stream"].insert(0, {"r": {"sauber": "OK"}.get(verdict, verdict.upper()), "p": str(p)})
                del st["stream"][9:]
                if st["done"] % 500 == 0:
                    self._save_cache(dict(cache))

        def remember(key, r):
            if key and r["verdict"] in ("sauber", "erlaubt") and len(r.get("hash") or "") == 64:
                cache[key] = r["hash"]

        # 1) Cache: unveränderte, sauber geprüfte Dateien nur gegen neue Signaturen halten
        todo = []
        for p in files:
            if self._stop.is_set():
                break
            try:
                stt = p.stat()
                key = f"{p}|{stt.st_size}|{int(stt.st_mtime)}"
            except OSError:
                key = None
            cached = cache.get(key) if key else None
            if isinstance(cached, str) and len(cached) == 64 and cached not in self.scanner.signatures:
                self.store.count_file(False)
                record(p, "sauber")
            else:
                todo.append((p, key))

        # 2) Rest prüfen – bei vielen Dateien auf mehrere Prozessorkerne verteilt
        def threaded(items):
            def one(item):
                p, key = item
                if self._stop.is_set():
                    return
                st["current"] = str(p)
                r = self.check(p, "scan")
                remember(key, r)
                record(p, r["verdict"])
            with ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(one, items))

        rest = todo
        if len(todo) > 60 and self.scanner.model is not None:
            try:
                from . import pool as wpool
                st["cores"] = wpool.workers()
                with wpool.make(self.scanner.threshold) as ex:
                    batch = wpool.workers() * 6
                    i = 0
                    while i < len(todo) and not self._stop.is_set():
                        chunk = todo[i:i + batch]
                        for (p, key), r in zip(chunk, ex.map(wpool._scan, [str(p) for p, _ in chunk])):
                            st["current"] = str(p)
                            r = self.finish(r, "scan")
                            remember(key, r)
                            record(p, r["verdict"])
                        i += len(chunk)
                    rest = []
            except Exception as e:
                self.store.log(f"Mehrkern-Prüfung nicht möglich, prüfe normal weiter: {e}", "warn")
                rest = todo[st["done"] - (len(files) - len(todo)):] if st["done"] >= len(files) - len(todo) else todo
        if rest and not self._stop.is_set():
            threaded(rest)
        self._save_cache(cache)
        dur = time.time() - st["started"]
        result = "abgebrochen" if self._stop.is_set() else (f"{st['threats']} Funde" if st["threats"] else "sauber")
        self.store.data["scans"].insert(0, {"ts": time.time(), "kind": kind, "dur": round(dur), "files": st["done"],
                                            "result": result, "device": platform.node()})
        del self.store.data["scans"][50:]
        self.store.data["stats"]["last_scan"] = time.time()
        self.store.log(f"{kind}scan fertig: {st['done']} Dateien, {result}", "ok" if not st["threats"] else "bad")
        st["running"] = False
        st["phase"] = "fertig"
        st["ended"] = time.time()
        if self.on_scan_done:
            try:
                self.on_scan_done(st)
            except Exception:
                pass

    def stop_scan(self):
        self._stop.set()

    # ---------- Signatur-Update ----------
    def update_signatures(self):
        if self.sig_state["running"]:
            return False
        self.sig_state = {"running": True, "msg": "Lade Signaturen …"}

        def work():
            from . import signatures
            try:
                key = self.store.data["settings"].get("abuse_key", "")
                n = signatures.update(key)
                full_err = ""
                if not signatures.full_done() and signatures.full_allowed() and time.time() - self._full_try > 3600:
                    self._full_try = time.time()
                    self.sig_state = {"running": True, "msg": "Lade Komplettliste (einmalig, kann dauern) …"}
                    try:
                        n += signatures.update_full(key)
                    except Exception as e:
                        full_err = f" · Komplettliste fehlgeschlagen: {e}"
                        self.store.log(f"Komplettliste nicht geladen: {e}", "warn")
                self.scanner.load_signatures()
                self.sig_state = {"running": False, "msg": f"+{n} neue Signaturen{full_err}"}
                self.store.log(f"Signatur-Update: +{n} neu, gesamt {len(self.scanner.signatures)}", "info")
            except Exception as e:
                self.sig_state = {"running": False, "msg": f"Update fehlgeschlagen: {e}"}
                self.store.log(f"Signatur-Update fehlgeschlagen: {e}", "warn")
        threading.Thread(target=work, daemon=True).start()
        return True

    def signature_loop(self):
        """Einmal am Tag automatisch aktualisieren."""
        from . import signatures
        while True:
            last = signatures.last_update()
            if self.store.data["settings"].get("abuse_key") and (not last or time.time() - last > 86400 or (not signatures.full_done() and signatures.full_allowed())):
                self.update_signatures()
            time.sleep(3600)

    # ---------- Download-Wache ----------
    def start_watch(self):
        if self._observer or not self.store.data["settings"]["realtime"]:
            return
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except Exception:
            self.store.log("Download-Wache nicht verfügbar (watchdog fehlt)", "warn")
            return
        core = self

        class H(FileSystemEventHandler):
            def _handle(self, path):
                if path.endswith((".crdownload", ".part", ".tmp")) or not core.scanner.wants(path) or core.excluded(path):
                    return
                threading.Thread(target=core._check_when_ready, args=(path,), daemon=True).start()

            def on_created(self, e):
                if not e.is_directory:
                    self._handle(e.src_path)

            def on_moved(self, e):
                if not e.is_directory:
                    self._handle(e.dest_path)

        dirs = self.watch_dirs()
        obs = Observer()
        for d in dirs:
            if Path(d).is_dir():
                obs.schedule(H(), d, recursive=False)
        obs.daemon = True
        obs.start()
        self._observer = obs
        self.store.log(f"Download-Wache aktiv: {', '.join(dirs)}", "info")

    def stop_watch(self):
        if self._observer:
            self._observer.stop()
            self._observer = None

    def restart_watch(self):
        self.stop_watch()
        self.start_watch()

    def _check_when_ready(self, path):
        # warten, bis der Browser fertig geschrieben hat
        last = -1
        for _ in range(30):
            try:
                size = os.path.getsize(path)
            except OSError:
                return
            if size == last and size > 0:
                break
            last = size
            time.sleep(1)
        self.check(path, "download")

    # ---------- Autostart-Wache ----------
    def autostart_check(self):
        now = autostart.entries()
        base = set(self.store.data["autostart_baseline"])
        new = [e for e in now if e["id"] not in base]
        first = not base
        for e in new:
            if not first:
                exe = autostart.exe_from_command(e["command"])
                verdict = "unbekannt"
                if Path(exe).is_file():
                    r = self.check(exe, "autostart")
                    verdict = r["verdict"]
                self.store.log(f"autostart +{e['name']} → {verdict}", "warn" if verdict != "sauber" else "ok")
        self.autostart_now = now
        self.store.data["autostart_baseline"] = [e["id"] for e in now]
        self.store.save()
        return now

    def autostart_loop(self):
        while True:
            if self.store.data["settings"]["autostart_watch"]:
                try:
                    self.autostart_check()
                except Exception as e:
                    self.store.log(f"Autostart-Check Fehler: {e}", "warn")
            time.sleep(60)
