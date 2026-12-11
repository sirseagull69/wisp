"""Wisp – KI-Antivirus für zu Hause. Start: python wisp.py"""
import os
import platform
import sys
import threading
import time
from pathlib import Path

from engine import quarantine, signatures, updater, winutil
from engine.version import VERSION
from engine.core import Core

BASE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def _ago(ts):
    if not ts:
        return "nie"
    return time.strftime("%d.%m. %H:%M", time.localtime(ts))


UPDATE = {"checked": None, "available": False, "latest": None, "notes": "", "url": None,
          "error": None, "installing": False, "progress": 0}


def check_update():
    try:
        UPDATE.update(updater.check(), error=None)
    except Exception as e:
        UPDATE["error"] = str(e)
    UPDATE["checked"] = time.time()


def update_loop():
    time.sleep(20)
    while True:
        check_update()
        time.sleep(6 * 3600)


class Api:
    def __init__(self, core: Core):
        self._core = core
        self._window = None

    # ---------- Zustand für die Oberfläche ----------
    def state(self):
        c, d = self._core, self._core.store.data
        s, st = d["settings"], d["stats"]
        days = []
        for i in range(6, -1, -1):
            t = time.time() - i * 86400
            key = time.strftime("%Y-%m-%d", time.localtime(t))
            v = d["daily"].get(key, {"files": 0, "threats": 0})
            days.append({"d": ["MO", "DI", "MI", "DO", "FR", "SA", "SO"][time.localtime(t).tm_wday], **v})
        q = quarantine.items()
        clean_days = int((time.time() - st["last_infection_ts"]) // 86400) if st["last_infection_ts"] else None
        return {
            "settings": s,
            "stats": {**st, "last_scan_txt": _ago(st["last_scan"]), "clean_days": clean_days,
                      "today": days[-1]["files"]},
            "engine": c.scanner.engine_name,
            "ai_ok": c.scanner.model is not None,
            "ai_error": c.scanner.ai_error,
            "signatures": len(c.scanner.signatures),
            "log": [{"t": time.strftime("%H:%M", time.localtime(e["ts"])), **e} for e in d["log"][:40]],
            "scan": c.scan_state,
            "scans": [{**x, "when": _ago(x["ts"])} for x in d["scans"][:8]],
            "events": len(c.events),
            "quarantine": [{**m, "date": _ago(m["ts"])} for m in q],
            "q_bytes": quarantine.used_bytes(),
            "days": days,
            "device": {"name": platform.node() or "Dieser PC", "os": f"{platform.system()} {platform.release()}"},
            "watching": c._observer is not None,
            "run_at_login": winutil.run_at_login(),
            "autostart": c.autostart_now[:8],
            "autostart_count": len(c.autostart_now),
            "watch_dirs": c.watch_dirs(),
            "exclude_dirs": s["exclude_dirs"],
            "allow": [{**a, "date": _ago(a["ts"])} for a in reversed(s["allow"])],
            "has_key": bool(s.get("abuse_key")),
            "dismissed": s.get("dismissed", []),
            "behavior": {"running": c.behavior.running, "canaries": len(c.behavior.canaries), **c.behavior.stats},
            "version": VERSION,
            "update": {**UPDATE, "checked_txt": _ago(UPDATE["checked"])},
            "sig": {**c.sig_state, "last": _ago(signatures.last_update())},
        }

    def next_event(self):
        return self._core.events[0] if self._core.events else None

    def event_action(self, action):
        if not self._core.events:
            return None
        ev = self._core.events.pop(0)
        qid = ev.get("quarantined")
        try:
            if action == "keep" and not qid and os.path.exists(ev["path"]):
                quarantine.put(ev)
                self._core.store.log(f"{ev['file']} → in Quarantäne", "warn")
            elif action == "delete":
                if qid:
                    quarantine.delete(qid)
                elif os.path.exists(ev["path"]):
                    os.remove(ev["path"])
                self._core.store.data["stats"]["deleted"] += 1
                self._core.store.log(f"{ev['file']} → gelöscht", "bad")
            elif action == "allow":
                if qid:
                    quarantine.restore(qid)
                self._core.allow(ev)
                self._core.store.data["stats"]["restored"] += 1
                self._core.store.log(f"{ev['file']} → von dir erlaubt", "warn")
        except Exception as e:
            self._core.store.log(f"Aktion fehlgeschlagen: {e}", "warn")
        self._core.store.save()
        return True

    # ---------- Scan-Ergebnis: Aktionen pro Fund ----------
    def finding_action(self, idx, action):
        fl = self._core.scan_state.get("findings") or []
        if not (0 <= idx < len(fl)) or fl[idx].get("done"):
            return False
        f = fl[idx]
        qid = f.get("quarantined")
        try:
            if action == "quarantine" and not qid and os.path.exists(f["path"]):
                f["quarantined"] = quarantine.put(f)["id"]
                self._core.store.log(f"{f['file']} → in Quarantäne", "warn")
                return True
            if action == "delete":
                if qid:
                    quarantine.delete(qid)
                elif os.path.exists(f["path"]):
                    os.remove(f["path"])
                self._core.store.data["stats"]["deleted"] += 1
                self._core.store.log(f"{f['file']} → gelöscht", "bad")
            elif action == "allow":
                if qid:
                    quarantine.restore(qid)
                self._core.allow(f)
                self._core.store.data["stats"]["restored"] += 1
                self._core.store.log(f"{f['file']} → von dir erlaubt", "warn")
            f["done"] = {"delete": "gelöscht", "allow": "erlaubt"}.get(action, action)
        except Exception as e:
            f["done"] = f"Fehler: {e}"
        self._core.store.save()
        return True

    # ---------- Scans ----------
    def start_scan(self, kind):
        target = None
        if kind in ("ordner", "datei"):
            import webview
            mode = webview.FOLDER_DIALOG if kind == "ordner" else webview.OPEN_DIALOG
            picked = self._window.create_file_dialog(mode)
            if not picked:
                return False
            target = picked[0]
        return self._core.start_scan(kind, target)

    def stop_scan(self):
        self._core.stop_scan()
        return True

    # ---------- Einstellungen ----------
    def set_setting(self, key, value):
        s = self._core.store.data["settings"]
        if key not in s:
            return False
        s[key] = value
        self._core.store.save()
        if key == "realtime":
            self._core.start_watch() if value else self._core.stop_watch()
        if key == "behavior":
            if value:
                self._core.behavior.start()
            else:
                self._core.behavior.stop()
                self._core.behavior.remove_canaries()
        if key == "abuse_key":
            self._core.store.log("abuse.ch-Key gespeichert", "info")
            self._core.update_signatures()
        else:
            self._core.store.log(f"{key} → {'an' if value else 'aus'}", "info")
        return True

    # ---------- Quarantäne ----------
    def q_restore(self, qid):
        meta = next((m for m in quarantine.items() if m["id"] == qid), None)
        p = quarantine.restore(qid)
        if meta:
            self._core.allow(meta)
        self._core.store.data["stats"]["restored"] += 1
        self._core.store.log(f"wiederhergestellt: {p}", "warn")
        return p

    def q_delete(self, qid):
        quarantine.delete(qid)
        self._core.store.data["stats"]["deleted"] += 1
        self._core.store.log("aus Quarantäne endgültig gelöscht", "ok")
        self._core.store.save()
        return True

    def autostart(self):
        return self._core.autostart_check()

    def set_run_at_login(self, value):
        on = winutil.set_run_at_login(bool(value))
        self._core.store.log(f"Mit Windows starten → {'an' if on else 'aus'}", "info")
        return on

    def update_signatures(self):
        return self._core.update_signatures()

    # ---------- Selbst-Update ----------
    def check_update(self):
        check_update()
        return UPDATE["available"]

    def install_update(self):
        if not UPDATE.get("url") or UPDATE["installing"]:
            return False
        UPDATE["installing"] = True

        def work():
            try:
                updater.install(UPDATE["url"], progress=lambda f: UPDATE.update(progress=round(f * 100)))
                self._core.store.log(f"Update auf {UPDATE['latest']} wird installiert …", "info")
                self._core.store.save()
                time.sleep(1.5)
                os._exit(0)  # Setup ersetzt die Dateien und startet Wisp neu
            except Exception as e:
                UPDATE.update(installing=False, error=f"Update fehlgeschlagen: {e}")
        threading.Thread(target=work, daemon=True).start()
        return True

    # ---------- Einstellungen: Ordner, Ausnahmen, Empfindlichkeit ----------
    def _pick_folder(self):
        import webview
        picked = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        return picked[0] if picked else None

    def add_dir(self, kind):
        d = self._pick_folder()
        if not d:
            return False
        s = self._core.store.data["settings"]
        if kind == "watch":
            if not s["watch_dirs"]:
                s["watch_dirs"] = list(self._core.watch_dirs())
            if d not in s["watch_dirs"]:
                s["watch_dirs"].append(d)
            self._core.restart_watch()
        else:
            if d not in s["exclude_dirs"]:
                s["exclude_dirs"].append(d)
        self._core.store.save()
        self._core.store.log(f"{'Überwacht' if kind == 'watch' else 'Ausnahme'}: {d}", "info")
        return True

    def remove_dir(self, kind, d):
        s = self._core.store.data["settings"]
        if kind == "watch":
            if not s["watch_dirs"]:
                s["watch_dirs"] = list(self._core.watch_dirs())
            s["watch_dirs"] = [x for x in s["watch_dirs"] if x != d]
            if not s["watch_dirs"]:
                s["watch_dirs"] = [str(Path.home() / "Downloads")]
            self._core.restart_watch()
        else:
            s["exclude_dirs"] = [x for x in s["exclude_dirs"] if x != d]
        self._core.store.save()
        return True

    def clear_log(self):
        self._core.store.data["log"] = []
        self._core.store.save()
        return True

    def dismiss_threat(self, qid):
        s = self._core.store.data["settings"]
        s.setdefault("dismissed", [])
        if qid not in s["dismissed"]:
            s["dismissed"].append(qid)
        self._core.store.save()
        return True

    def q_delete_all(self):
        n = 0
        for m in quarantine.items():
            quarantine.delete(m["id"])
            n += 1
        self._core.store.data["stats"]["deleted"] += n
        self._core.store.log(f"Quarantäne geleert ({n} Dateien)", "info")
        self._core.store.save()
        return n

    def reset_stats(self):
        d = self._core.store.data
        d["stats"].update(files_checked=0, threats_total=0, last_infection_ts=None, deleted=0, restored=0)
        d["daily"] = {}
        d["scans"] = []
        self._core.store.log("Statistik zurückgesetzt", "info")
        self._core.store.save()
        return True

    def remove_allow(self, h):
        s = self._core.store.data["settings"]
        s["allow"] = [a for a in s["allow"] if a["hash"] != h]
        self._core.store.save()
        self._core.store.log("Ausnahme entfernt", "info")
        return True

    def set_threshold(self, v):
        v = max(0.4, min(0.95, float(v)))
        self._core.store.data["settings"]["threshold"] = v
        self._core.scanner.threshold = v
        self._core.store.save()
        return v


class Tray:
    """Symbol unten rechts in der Taskleiste: Wisp läuft weiter, auch wenn das Fenster zu ist."""
    def __init__(self, core, window):
        self.core, self.window, self.icon = core, window, None

    def start(self):
        try:
            import pystray
            from PIL import Image, ImageDraw
        except Exception:
            return False
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.polygon([(32, 3), (58, 13), (58, 34), (32, 61), (6, 34), (6, 13)], fill=(7, 9, 12, 255), outline=(182, 255, 92, 255), width=4)
        d.ellipse((23, 23, 41, 41), fill=(182, 255, 92, 255))
        menu = pystray.Menu(
            pystray.MenuItem("Wisp öffnen", self.show, default=True),
            pystray.MenuItem("Schnellscan", lambda: self.core.start_scan("schnell")),
            pystray.MenuItem("Beenden", self.quit),
        )
        self.icon = pystray.Icon("Wisp", img, f"Wisp {VERSION} – Echtzeitschutz aktiv", menu)
        self.icon.run_detached()
        return True

    def show(self, *_):
        self.window.show()
        self.window.restore()

    def notify(self, res):
        if self.icon:
            title = "Bedrohung gestoppt" if res.get("quarantined") else ("Bedrohung gefunden" if res["verdict"] == "gefährlich" else "Verdächtige Datei")
            try:
                self.icon.notify(f"{res['file']} – {res.get('threat') or ''}", f"Wisp: {title}")
            except Exception:
                pass

    def quit(self, *_):
        self.core.store.save()
        if self.icon:
            self.icon.stop()
        self.window.events.closing -= on_closing_holder[0]
        self.window.destroy()


on_closing_holder = [None]


def selftest(out):
    """Wisp.exe --selftest <datei>: prüft im GitHub-Build, ob die KI in der fertigen exe lädt."""
    from engine.ai import AI
    ai = AI()
    lines = [f"Wisp {VERSION} Selbsttest", f"KI: {ai.name or '-'} | Fehler: {ai.error}"]
    for f in (r"C:\Windows\System32\notepad.exe", r"C:\Windows\explorer.exe", r"C:\Windows\System32\Windows.Data.Pdf.dll"):
        lines.append(f"{f}: {ai.score(Path(f))} {ai.last_error or ''}")
    Path(out).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    if "--selftest" in sys.argv:
        selftest(sys.argv[sys.argv.index("--selftest") + 1])
        return
    import webview
    start_hidden = "--tray" in sys.argv
    core = Core()
    core.start_watch()
    if core.store.data["settings"].get("behavior", True):
        core.behavior.start()
    threading.Thread(target=core.autostart_loop, daemon=True).start()
    threading.Thread(target=core.signature_loop, daemon=True).start()
    if getattr(sys, "frozen", False):
        threading.Thread(target=update_loop, daemon=True).start()
    api = Api(core)
    win = webview.create_window("Wisp", (BASE / "ui" / "index.html").as_uri() + "#app", js_api=api, hidden=start_hidden,
                                width=1320, height=900, min_size=(980, 680), background_color="#07090C")
    api._window = win
    tray = Tray(core, win)

    def on_event(res):
        tray.notify(res)
        if res["verdict"] == "gefährlich":
            try:
                tray.show()  # Fund-Fenster soll man sehen
            except Exception:
                pass
    core.on_event = on_event

    def on_scan_done(st):
        n = len(st.get("findings") or [])
        if tray.icon:
            try:
                tray.icon.notify("Keine Bedrohungen gefunden." if not n else f"{n} Fund(e) – Details in Wisp unter SCAN.",
                                 f"Wisp: {st['kind'].capitalize()}scan fertig")
            except Exception:
                pass
    core.on_scan_done = on_scan_done

    def on_closing():
        if tray.icon:      # Fenster schließen = in den Tray, Schutz läuft weiter
            win.hide()
            return False
        return True
    on_closing_holder[0] = on_closing
    win.events.closing += on_closing

    def started():
        if not tray.start():
            core.store.log("Tray-Symbol nicht verfügbar (pystray fehlt) – Schließen beendet Wisp", "warn")
            if start_hidden:
                win.show()
    webview.start(started)
    core.store.save()


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()   # Pflicht für Mehrkern-Prüfung in der fertigen exe
    main()
