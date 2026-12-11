"""Lädt Chakra Petch + JetBrains Mono als woff2 nach ui/fonts (für Offline-Nutzung)."""
import os, re, urllib.request
CSS = "https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"}
out = os.path.join(os.path.dirname(__file__), "..", "ui", "fonts")
os.makedirs(out, exist_ok=True)
try:
    css = urllib.request.urlopen(urllib.request.Request(CSS, headers=UA), timeout=30).read().decode()
    # nur latin-Blöcke behalten
    blocks = re.findall(r"/\* (latin(?:-ext)?) \*/\s*(@font-face \{.*?\})", css, re.S)
    keep, n = [], 0
    for sub, block in blocks:
        url = re.search(r"url\((https://[^)]+\.woff2)\)", block).group(1)
        fam = re.search(r"font-family: '([^']+)'", block).group(1).replace(" ", "")
        wt = re.search(r"font-weight: (\d+)", block).group(1)
        name = f"{fam}-{wt}-{sub}.woff2"
        with open(os.path.join(out, name), "wb") as f:
            f.write(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30).read())
        keep.append(block.replace(url, name)); n += 1
    with open(os.path.join(out, "fonts.css"), "w", encoding="utf-8") as f:
        f.write("\n".join(keep))
    print("Schriften:", n)
except Exception as e:
    print("Schriften nicht geladen:", e)
    open(os.path.join(out, "fonts.css"), "w").close()
