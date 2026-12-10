"""Selbst-Update über GitHub Releases: neue Wisp-Setup.exe laden und still installieren."""
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

from .version import REPO, VERSION

API = f"https://api.github.com/repos/{REPO}/releases/latest"


def _ver(v: str):
    v = v.lstrip("vV").split("-")[0]
    return tuple(int(x) if x.isdigit() else 0 for x in (v.split(".") + ["0", "0"])[:3])


def check(timeout=15) -> dict:
    req = urllib.request.Request(API, headers={"User-Agent": f"Wisp/{VERSION}", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        rel = json.loads(r.read().decode("utf-8"))
    tag = rel.get("tag_name", "")
    asset = next((a for a in rel.get("assets", []) if a["name"].lower().endswith("setup.exe")), None)
    return {
        "current": VERSION,
        "latest": tag.lstrip("vV"),
        "available": bool(asset) and _ver(tag) > _ver(VERSION),
        "notes": (rel.get("body") or "")[:600],
        "url": asset["browser_download_url"] if asset else None,
    }


def install(url: str, progress=None) -> str:
    """Lädt das Setup herunter und startet es still. Wisp beendet sich danach, das Setup startet es neu."""
    dst = os.path.join(tempfile.gettempdir(), "Wisp-Setup.exe")
    req = urllib.request.Request(url, headers={"User-Agent": f"Wisp/{VERSION}"})
    with urllib.request.urlopen(req, timeout=60) as r, open(dst, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if progress and total:
                progress(done / total)
    if sys.platform == "win32":
        subprocess.Popen([dst, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS"],
                         creationflags=0x00000008 | 0x00000200)  # DETACHED_PROCESS | NEW_PROCESS_GROUP
    return dst
