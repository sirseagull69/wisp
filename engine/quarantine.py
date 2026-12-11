"""Quarantäne: Dateien werden verschoben und verschlüsselt (XOR), damit sie nicht mehr starten können."""
import json
import os
import shutil
import time
import uuid
from pathlib import Path

from .store import data_dir

KEY = 0x5A


def _qdir() -> Path:
    d = data_dir() / "quarantine"
    d.mkdir(exist_ok=True)
    return d


def _xor_copy(src: Path, dst: Path):
    with open(src, "rb") as a, open(dst, "wb") as b:
        while True:
            chunk = a.read(1 << 20)
            if not chunk:
                break
            b.write(bytes(x ^ KEY for x in chunk))


def put(result: dict) -> dict:
    src = Path(result["path"])
    qid = uuid.uuid4().hex[:12]
    blob = _qdir() / f"{qid}.wisp"
    _xor_copy(src, blob)
    meta = {
        "id": qid, "file": src.name, "original": str(src), "threat": result.get("threat"),
        "score": result.get("score"), "reasons": result.get("reasons", []), "hash": result.get("hash"),
        "size": result.get("size"), "ts": time.time(), "device": os.environ.get("COMPUTERNAME", "Dieser PC"),
    }
    try:
        os.remove(src)
    except Exception as e:
        # Keine Rechte (z. B. C:\Windows): Kopie wieder weg, Datei bleibt wo sie ist
        blob.unlink(missing_ok=True)
        raise PermissionError(f"Datei konnte nicht verschoben werden (keine Rechte): {src}") from e
    (_qdir() / f"{qid}.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    return meta


def items() -> list:
    out = []
    for f in _qdir().glob("*.json"):
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except Exception:
            pass
    return sorted(out, key=lambda m: m["ts"], reverse=True)


def restore(qid: str) -> str:
    meta = json.loads((_qdir() / f"{qid}.json").read_text(encoding="utf-8"))
    dst = Path(meta["original"])
    if dst.exists() and dst.stat().st_size == meta.get("size"):
        delete(qid)  # Original ist noch da (wurde nie entfernt) – nur den Eintrag aufräumen
        return str(dst)
    if dst.exists():
        dst = dst.with_name(dst.stem + "_wiederhergestellt" + dst.suffix)
    dst.parent.mkdir(parents=True, exist_ok=True)
    _xor_copy(_qdir() / f"{qid}.wisp", dst)  # XOR nochmal = Original
    delete(qid)
    return str(dst)


def delete(qid: str):
    for ext in (".wisp", ".json"):
        try:
            (_qdir() / f"{qid}{ext}").unlink()
        except FileNotFoundError:
            pass


def used_bytes() -> int:
    return sum(f.stat().st_size for f in _qdir().glob("*.wisp"))
