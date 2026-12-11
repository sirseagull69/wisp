"""Signatur-Update: lädt aktuelle Hashes bekannter Schadsoftware von MalwareBazaar (abuse.ch)."""
import io
import re
import time
import urllib.error
import urllib.request
import zipfile

import numpy as np

from .store import data_dir

URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
FULL_URLS = ["https://mb-api.abuse.ch/v2/files/exports/{key}/sha256_full.txt.zip",
             "https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
             "https://mb-api.abuse.ch/v2/files/exports/{key}/full.zip"]
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FIND64 = re.compile(r"\b[0-9a-f]{64}\b")


def online_file():
    return data_dir() / "signatures_online.txt"


def update(key: str, timeout=30) -> int:
    """Lädt die Liste der letzten Funde (ca. 48 Std.) und hängt sie an die lokale Online-Liste an.
    Braucht einen kostenlosen Auth-Key von https://auth.abuse.ch/"""
    key = re.sub(r"[\s\"'<>]", "", key or "")
    if not key:
        raise RuntimeError("Kein abuse.ch-Key eingetragen (kostenlos auf auth.abuse.ch)")
    text, last = None, None
    # erst Key im Pfad (wie in der Doku), sonst als Parameter
    for url in (URL.format(key=key), "https://mb-api.abuse.ch/v2/files/exports/recent.csv?auth-key=" + key):
        req = urllib.request.Request(url, headers={"User-Agent": "Wisp", "Auth-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                text = r.read().decode("utf-8", errors="ignore")
            break
        except urllib.error.HTTPError as e:
            last = e
    if text is None:
        code = getattr(last, "code", "?")
        if code in (401, 403):
            raise RuntimeError(f"abuse.ch lehnt den Key ab (HTTP {code}) – Key neu kopieren oder ein paar Minuten warten")
        raise RuntimeError(f"abuse.ch antwortet mit HTTP {code}")
    new = set(FIND64.findall(text.lower()))
    if not new:
        raise RuntimeError("Keine Hashes in der Antwort gefunden")
    f = online_file()
    old = set()
    if f.exists():
        old = {l.strip() for l in f.read_text(encoding="utf-8").splitlines() if HEX64.match(l.strip())}
    allh = old | new
    # Liste nicht endlos wachsen lassen: höchstens ~500.000 Einträge
    f.write_text("\n".join(sorted(allh)), encoding="utf-8")
    (data_dir() / "signatures_online.ts").write_text(str(time.time()))
    return len(new - old)


def last_update():
    p = data_dir() / "signatures_online.ts"
    try:
        return float(p.read_text())
    except Exception:
        return None


def _set_full_pause(sec):
    (data_dir() / "signatures_full_next.ts").write_text(str(time.time() + sec))


def full_allowed():
    """Komplettliste nur selten versuchen (abuse.ch erlaubt höchstens 1x pro Stunde, bremst sonst bis 72 Std.)."""
    try:
        return time.time() >= float((data_dir() / "signatures_full_next.ts").read_text())
    except Exception:
        return True


def full_done():
    return (data_dir() / "signatures_full.ts").exists()


def _download_resume(url, key, path, timeout, tries=6):
    """Lädt eine große Datei und macht nach Verbindungsabbrüchen dort weiter, wo sie aufgehört hat."""
    import http.client
    if path.exists():
        path.unlink()
    total = None
    for _ in range(tries):
        have = path.stat().st_size if path.exists() else 0
        if total is not None and have >= total:
            return
        h = {"User-Agent": "Wisp", "Auth-Key": key}
        if have:
            h["Range"] = f"bytes={have}-"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                if have and r.status != 206:      # Server kann kein Weiterladen -> von vorn
                    have = 0
                    path.unlink()
                cr = r.headers.get("Content-Range")
                if cr and "/" in cr and cr.rsplit("/", 1)[1].isdigit():
                    total = int(cr.rsplit("/", 1)[1])
                elif r.headers.get("Content-Length") and not have:
                    total = int(r.headers["Content-Length"])
                with open(path, "ab") as out:
                    while True:
                        try:
                            chunk = r.read(1 << 16)
                        except http.client.IncompleteRead as e:
                            out.write(e.partial)
                            raise
                        if not chunk:
                            break
                        out.write(chunk)
            if total is None or path.stat().st_size >= total:
                return
        except urllib.error.HTTPError as e:
            if e.code == 416:     # schon komplett
                return
            raise
        except (http.client.IncompleteRead, ConnectionError, TimeoutError, OSError):
            time.sleep(20)
    raise RuntimeError(f"Download bricht immer wieder ab ({path.stat().st_size if path.exists() else 0} Bytes)")


def update_full(key: str, timeout=300) -> int:
    """Lädt einmal die komplette MalwareBazaar-Liste (alle Hashes, zip). abuse.ch: höchstens 1x pro Stunde."""
    key = re.sub(r"[\s\"'<>]", "", key or "")
    _set_full_pause(3 * 3600)     # schon vor dem Versuch: auch bei Absturz nicht gleich wieder
    tmp = data_dir() / "full_download.zip"
    errors = []
    for url in FULL_URLS:
        try:
            _download_resume(url.format(key=key), key, tmp, timeout)
            if zipfile.is_zipfile(tmp):
                break
            errors.append(url.rsplit("/", 1)[1] + ": keine zip")
        except urllib.error.HTTPError as e:
            errors.append(url.rsplit("/", 1)[1] + f": HTTP {e.code}")
            if e.code == 429:     # abuse.ch bremst: nicht weiter anfragen, 24 Std. Pause
                _set_full_pause(24 * 3600)
                raise RuntimeError("abuse.ch bremst gerade (zu viele Anfragen) – neuer Versuch in 24 Std.")
        except Exception as e:
            errors.append(url.rsplit("/", 1)[1] + f": {e}")
    else:
        _set_full_pause(6 * 3600)
        raise RuntimeError(" | ".join(errors) + " – neuer Versuch in 6 Std.")
    new = set()
    with zipfile.ZipFile(tmp) as z:
        for name in z.namelist():
            with z.open(name) as f:
                for line in io.TextIOWrapper(f, encoding="utf-8", errors="ignore"):
                    new.update(FIND64.findall(line.lower()))
    try:
        tmp.unlink()
    except OSError:
        pass
    if len(new) < 1000:
        raise RuntimeError("Komplettliste sah leer aus")
    f = online_file()
    old = set()
    if f.exists():
        old = {l.strip() for l in f.read_text(encoding="utf-8").splitlines() if HEX64.match(l.strip())}
    allh = old | new
    f.write_text("\n".join(sorted(allh)), encoding="utf-8")
    (data_dir() / "signatures_full.ts").write_text(str(time.time()))
    (data_dir() / "signatures_online.ts").write_text(str(time.time()))
    return len(new - old)


class SigSet:
    """Speichersparende Hash-Liste: nur die ersten 64 Bit jedes SHA-256, sortiert (1 Mio. Hashes ≈ 8 MB)."""
    def __init__(self, hashes=()):
        arr = np.fromiter((int(h[:16], 16) for h in hashes), dtype=np.uint64)
        self.arr = np.unique(arr)

    def __len__(self):
        return int(self.arr.size)

    def __contains__(self, h):
        if not h or len(h) < 16:
            return False
        v = np.uint64(int(h[:16], 16))
        i = int(np.searchsorted(self.arr, v))
        return i < self.arr.size and self.arr[i] == v
