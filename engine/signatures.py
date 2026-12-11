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
FULL_URLS = ["https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
             "https://mb-api.abuse.ch/v2/files/exports/{key}/sha256_full.txt.zip",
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


def full_done():
    return (data_dir() / "signatures_full.ts").exists()


def update_full(key: str, timeout=300) -> int:
    """Lädt einmal die komplette MalwareBazaar-Liste (alle Hashes, zip). abuse.ch: höchstens 1x pro Stunde."""
    key = re.sub(r"[\s\"'<>]", "", key or "")
    tmp = data_dir() / "full_download.zip"
    errors = []
    for url in FULL_URLS:
        req = urllib.request.Request(url.format(key=key), headers={"User-Agent": "Wisp", "Auth-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, "wb") as out:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            if zipfile.is_zipfile(tmp):
                break
            errors.append(url.rsplit("/", 1)[1] + ": keine zip")
        except urllib.error.HTTPError as e:
            errors.append(url.rsplit("/", 1)[1] + f": HTTP {e.code}")
        except Exception as e:
            errors.append(url.rsplit("/", 1)[1] + f": {e}")
    else:
        raise RuntimeError(" | ".join(errors))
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
