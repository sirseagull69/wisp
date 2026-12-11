"""Kurzer KI-Test im Build: echte Windows-Programme sollten harmlos aussehen."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine.ai import AI  # noqa: E402

ai = AI()
print("Modell:", ai.name, "| Fehler:", ai.error)
if not ai.model:
    sys.exit(1)
for p in [r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\cmd.exe", r"C:\Windows\explorer.exe"]:
    print(p, ai.score(Path(p)))
