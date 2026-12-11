"""Signatur-Update: lädt aktuelle Hashes bekannter Schadsoftware von MalwareBazaar (abuse.ch)."""
import re
import time
import urllib.error
import urllib.request

from .store import data_dir

URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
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
    if len(allh) > 500_000:
        allh = set(list(allh)[-500_000:])
    f.write_text("\n".join(sorted(allh)), encoding="utf-8")
    (data_dir() / "signatures_online.ts").write_text(str(time.time()))
    return len(new - old)


def last_update():
    p = data_dir() / "signatures_online.ts"
    try:
        return float(p.read_text())
    except Exception:
        return None
