"""Die Prüf-Engine von Wisp.

Drei Stufen, von schnell nach schlau:
1. Hash-Liste: bekannte Schadsoftware (signatures.txt, SHA-256 je Zeile)
2. Heuristik: Merkmale, die bei Viren typisch sind (gepackter Code, Autostart-Befehle, Tarn-Endungen …)
3. KI-Modell (optional): EMBER-LightGBM-Modell für Windows-Programme, wenn installiert
Jede Stufe liefert Gründe in normalem Deutsch.
"""
import hashlib
import sys
import tempfile
import zipfile
import math
import os
import re
from pathlib import Path

try:
    import pefile  # Windows-Programme zerlegen
except Exception:  # pragma: no cover
    pefile = None

BASE = Path(__file__).resolve().parent.parent
SIG_FILE = BASE / "signatures.txt"

EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".sys", ".cpl", ".msi"}
# Nur Dateien, die man per Doppelklick startet, können sich per „doppelter Endung“ tarnen.
# (.lnk nicht: Windows legt unter „Zuletzt verwendet“ selbst Verknüpfungen wie „Foto.png.lnk“ an.
#  .dll/.sys nicht: Namen wie „Windows.Data.Pdf.dll“ sind normal.)
CLICK_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".hta", ".wsf", ".ps1"}
# Orte, an denen neue Schadsoftware typischerweise landet (vom Benutzer beschreibbar)
USER_DIRS = ("c:\\users\\", "c:\\programdata\\", "c:\\temp\\", "c:\\tmp\\")
SYSTEM_DIRS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\")
SCRIPT_EXT = {".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".lnk", ".jar"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm"}
CHECK_EXT = EXEC_EXT | SCRIPT_EXT | MACRO_EXT | {".zip", ".rar", ".7z", ".iso", ".img"}
MAX_SIZE = 150 * 1024 * 1024
BAIT = re.compile(r"(crack|keygen|free[_\- ]?(v[_\- ]?bucks|robux|nitro)|hack|cheat|generator|patch|activator|loader)", re.I)
SUSPICIOUS_IMPORTS = {
    "VirtualAllocEx": "kann Code in andere Programme einschleusen",
    "WriteProcessMemory": "schreibt in den Speicher anderer Programme",
    "CreateRemoteThread": "startet Code in fremden Programmen",
    "SetWindowsHookExA": "kann Tastatureingaben mitlesen",
    "SetWindowsHookExW": "kann Tastatureingaben mitlesen",
    "GetAsyncKeyState": "fragt Tastendrücke ab (typisch für Keylogger)",
    "URLDownloadToFileA": "lädt heimlich Dateien aus dem Internet",
    "URLDownloadToFileW": "lädt heimlich Dateien aus dem Internet",
    "CryptEncrypt": "verschlüsselt Daten (Ransomware-Verdacht)",
}
SUSPICIOUS_STRINGS = [
    (rb"CurrentVersion\\Run", "will sich in den Autostart eintragen"),
    (rb"vssadmin(\.exe)? delete shadows", "will Windows-Sicherungen löschen (Ransomware!)"),
    (rb"discord(app)?\.com/api/webhooks", "schickt Daten an einen Discord-Webhook"),
    (rb"Local Storage\\leveldb", "sucht nach gespeicherten Logins (z. B. Discord)"),
    (rb"Login Data", "greift auf gespeicherte Browser-Passwörter zu"),
    (rb"powershell.{0,40}-enc", "startet versteckte PowerShell-Befehle"),
    (rb"FromBase64String", "entschlüsselt versteckten Code"),
]


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    try:
        import numpy as np
        c = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        pr = c[c > 0] / len(data)
        return float(-(pr * np.log2(pr)).sum())
    except ImportError:
        counts = [data.count(bytes([i])) for i in range(256)]
        n = len(data)
        return -sum(c / n * math.log2(c / n) for c in counts if c)


class Scanner:
    def __init__(self, use_ai=True):
        self.signatures = ()
        self.load_signatures()
        self.model = None
        self.ai_error = None
        self.threshold = 0.70
        if use_ai:
            self._load_model()

    def load_signatures(self):
        from .signatures import online_file, SigSet

        def lines():
            for f in (SIG_FILE, online_file()):
                if f.exists():
                    with open(f, encoding="utf-8", errors="ignore") as fh:
                        for line in fh:
                            line = line.strip().lower()
                            if len(line) == 64:
                                yield line
        self.signatures = SigSet(lines())

    # ---------- KI-Modell (EMBER2024) ----------
    def _load_model(self):
        from .ai import AI
        self.ai = AI()
        self.model = self.ai.model
        self.ai_error = self.ai.error

    @property
    def engine_name(self):
        return "Signaturen + Heuristik + KI (EMBER2024)" if self.model else "Signaturen + Heuristik"

    # ---------- Hauptfunktion ----------
    def wants(self, path) -> bool:
        p = Path(path)
        ext = p.suffix.lower()
        return ext in CHECK_EXT or (len(p.suffixes) >= 2 and ext in SCRIPT_EXT)

    def scan(self, path, depth=0) -> dict:
        p = Path(path)
        try:
            own = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else BASE
            if depth == 0 and (p.resolve() == Path(sys.executable).resolve() or own in p.resolve().parents) and getattr(sys, "frozen", False):
                return {"path": str(p), "file": p.name, "score": 0.0, "reasons": [], "threat": None,
                        "verdict": "sauber", "hash": None, "size": 0, "engine": ["eigene-datei"]}
        except Exception:
            pass
        res = {"path": str(p), "file": p.name, "score": 0.0, "reasons": [],
               "threat": None, "verdict": "sauber", "hash": None, "size": 0, "engine": []}
        try:
            res["size"] = p.stat().st_size
            if res["size"] > MAX_SIZE:
                res["verdict"] = "übersprungen"
                return res
            res["hash"] = sha256(p)
        except Exception as e:
            res["verdict"] = "nicht lesbar"
            res["reasons"].append(str(e))
            return res

        if res["hash"] in self.signatures:
            res.update(score=1.0, threat="Bekannte.Schadsoftware", verdict="gefährlich")
            res["reasons"].append("Steht auf der Liste bekannter Schadsoftware")
            res["engine"].append("signatur")
            return res

        if p.suffix.lower() == ".zip" and depth == 0:
            return self._scan_zip(p, res)

        score, reasons, family, trusted = self._heuristics(p)
        res["engine"].append("heuristik")

        ext = p.suffix.lower()
        if ext in EXEC_EXT and self.model and not trusted:
            # signierte Programme im Windows-/Programme-Ordner: KI sparen (Hauptgrund für langsame Vollscans)
            ai = self.ai.score(p)
            if ai is not None:
                res["engine"].append("ki")
                res["ai"] = round(ai, 3)
                if ai >= 0.6:
                    reasons.insert(0, f"Die KI hält die Datei zu {round(ai * 100)} % für Schadsoftware")
                elif ai < 0.3 and score > 0:
                    reasons.append(f"Die KI hält die Datei eher für harmlos ({round(ai * 100)} %)")
                # KI zählt stärker; sagt sie „harmlos“, werden Regel-Fehlalarme gedämpft
                score = max(0.65 * ai + 0.35 * score, score if ai >= 0.3 else score * 0.7)
                if str(p).lower().startswith(SYSTEM_DIRS):
                    # Programme-/Windows-Ordner (nur mit Admin-Rechten beschreibbar): die KI allein sperrt hier nichts ein.
                    # Sehr sichere Treffer werden nur als „verdächtig“ gemeldet, der Rest gar nicht.
                    score = min(score, self.threshold - 0.25) if ai < 0.9 else min(max(score, ai), self.threshold - 0.05)
                elif ai >= 0.9:
                    score = max(score, ai)

        res["score"] = round(min(score, 1.0), 2)
        res["reasons"] = reasons[:5]
        self._judge(res, family)
        return res

    def _judge(self, res, family=None):
        if res["score"] >= self.threshold:
            res["verdict"] = "gefährlich"
            res["threat"] = res.get("threat") or family or "Verdacht.Heuristik"
        elif res["score"] >= self.threshold - 0.2:
            res["verdict"] = "verdächtig"
            res["threat"] = res.get("threat") or family or "Verdacht.Gering"

    # ---------- Zip-Dateien ----------
    def _scan_zip(self, p: Path, res: dict) -> dict:
        res["engine"].append("zip")
        try:
            zf = zipfile.ZipFile(p)
        except Exception:
            res["reasons"].append("Zip-Datei ist kaputt oder getarnt")
            res["score"] = 0.3
            self._judge(res)
            return res
        worst, checked = None, 0
        exe_inside = False
        with zf, tempfile.TemporaryDirectory(prefix="wisp_") as tmp:
            for info in zf.infolist()[:300]:
                if info.is_dir():
                    continue
                name = Path(info.filename).name
                inner = Path(tmp) / f"{checked}_{name}"
                if Path(name).suffix.lower() in EXEC_EXT | SCRIPT_EXT:
                    exe_inside = True
                if info.flag_bits & 0x1:  # verschlüsselt
                    continue
                if not self.wants(name) or info.file_size > 50 * 1024 * 1024:
                    continue
                try:
                    with zf.open(info) as src, open(inner, "wb") as dst:
                        dst.write(src.read())
                except Exception:
                    continue
                checked += 1
                r = self.scan(inner, depth=1)
                if worst is None or r["score"] > worst[1]["score"]:
                    worst = (info.filename, r)
            encrypted = any(i.flag_bits & 0x1 for i in zf.infolist())
        res["inner_checked"] = checked
        if worst and worst[1]["score"] > 0:
            name, r = worst
            res["score"] = r["score"]
            res["threat"] = r["threat"]
            res["reasons"] = [f"In der Zip steckt „{name}“"] + r["reasons"][:4]
        if encrypted and exe_inside:
            res["score"] = max(res["score"], 0.55)
            res["reasons"].append("Passwortgeschützte Zip mit einem Programm drin (klassischer Viren-Trick)")
            res["threat"] = res["threat"] or "Verdacht.ZipMitPasswort"
        self._judge(res)
        return res

    # ---------- Heuristik ----------
    def _heuristics(self, p: Path):
        reasons, points, family = [], 0.0, None
        name = p.name
        ext = p.suffix.lower()
        suffixes = [s.lower() for s in p.suffixes]

        in_system = str(p).lower().startswith(SYSTEM_DIRS)
        if len(suffixes) >= 2 and suffixes[-2] in {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".mp3", ".xlsx", ".zip"} \
                and ext in CLICK_EXT and not in_system:
            points += 0.75
            reasons.append(f"Doppelte Endung: tarnt ein Programm als {suffixes[-2]}-Datei")
            family = "Tarnung.DoppelteEndung"
        if "‮" in name:
            points += 0.6
            reasons.append("Versteckt seine echte Endung mit einem Trick-Zeichen")
            family = "Tarnung.RLO"
        if BAIT.search(name) and ext in EXEC_EXT | SCRIPT_EXT:
            points += 0.15
            reasons.append("Der Name lockt mit Gratis-Zeug oder Cracks")
        if ext in MACRO_EXT:
            points += 0.25
            reasons.append("Office-Datei mit Makros (die starten beim Öffnen Code)")
            family = family or "Makro.Verdacht"
        if ext in {".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf"}:
            points += 0.2
            reasons.append("Skript-Datei, die Windows direkt ausführt")

        try:
            with open(p, "rb") as f:
                head = f.read(2 * 1024 * 1024)
        except Exception:
            head = b""

        signed = False
        if ext in EXEC_EXT and pefile and head[:2] == b"MZ":
            pts, why, fam, signed = self._pe_checks(p)
            points += pts
            reasons += why
            family = family or fam
        if not (signed and in_system):
            for pat, why in SUSPICIOUS_STRINGS:
                if re.search(pat, head, re.I):
                    points += 0.18
                    reasons.append(why)
                    if b"webhooks" in pat or b"leveldb" in pat or b"Login Data" in pat:
                        family = family or "Stealer.Verdacht"
                    if b"vssadmin" in pat:
                        family = "Ransomware.Verdacht"
                        points += 0.3

        if signed or in_system:
            # Signierte Programme bzw. Windows-/Programm-Ordner: Regeln allein reichen nicht für Alarm
            points = min(points, 0.35)
        # KI sparen: signiert und nicht in Benutzer-/Temp-Ordnern (dort kommt Neues meist an)
        low = str(p).lower()
        trusted = signed and (in_system or not low.startswith(USER_DIRS))
        return min(points, 1.0), reasons, family, bool(trusted)

    def _pe_checks(self, p: Path):
        pts, why, fam = 0.0, [], None
        try:
            pe = pefile.PE(str(p), fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        except Exception:
            return 0.25, ["Programm-Aufbau ist kaputt oder absichtlich verbogen"], None, False

        packed = 0
        for s in pe.sections:
            nm = s.Name.rstrip(b"\x00").decode(errors="ignore")
            ent = entropy(s.get_data(length=min(s.SizeOfRawData, 2 * 1024 * 1024)))
            if ent > 7.2 and s.SizeOfRawData > 4096:
                packed += 1
            if nm.upper().startswith(("UPX", ".ASPACK", ".THEMIDA", ".VMP")):
                why.append(f"Mit einem Packer verpackt ({nm})")
                pts += 0.15
            if (s.Characteristics & 0x20000000) and (s.Characteristics & 0x80000000):
                why.append(f"Bereich {nm or '?'} ist gleichzeitig ausführbar und beschreibbar")
                pts += 0.15
        if packed:
            pts += 0.2
            why.append("Code ist absichtlich unlesbar gemacht (verschlüsselt/gepackt)")
            fam = "Dropper.Verdacht"

        imports = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        imports.add(imp.name.decode(errors="ignore"))
        else:
            pts += 0.15
            why.append("Versteckt, welche Windows-Funktionen es benutzt")
        hits = [k for k in SUSPICIOUS_IMPORTS if k in imports]
        for k in hits[:3]:
            why.append(SUSPICIOUS_IMPORTS[k])
        pts += min(0.12 * len(hits), 0.4)
        if {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= imports:
            fam = "Trojan.Injector"
            pts += 0.15
        if {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"} & imports and "GetAsyncKeyState" in imports:
            fam = fam or "Spyware.Keylogger"

        signed = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress != 0
        pe.close()
        if signed:
            # Signierte Installer sind fast immer gepackt – das allein ist kein Verdacht
            return max(min(pts - 0.2, 0.3), 0.0), why, None if pts < 0.5 else fam, True
        pts += 0.05
        why.append("Kein Hersteller hat das Programm unterschrieben")
        return max(pts, 0.0), why, fam, False
