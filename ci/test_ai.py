"""KI-Test im Build: echte Windows-Programme sollten harmlos aussehen."""
import glob
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine.ai import AI  # noqa: E402

ai = AI()
print("Modell:", ai.name, "| Fehler:", ai.error)
if not ai.model:
    sys.exit(1)
files = sorted(glob.glob(r"C:\Windows\System32\*.exe"))[:60] + [r"C:\Windows\explorer.exe"]
scores, none, t = [], 0, time.time()
for p in files:
    s = ai.score(Path(p))
    if s is None:
        none += 1
        print("kein Score:", p, Path(p).stat().st_size // 1024, "KB", ai.last_error)
        ai.last_error = None
    else:
        scores.append((s, p))
scores.sort(reverse=True)
print(f"{len(scores)} bewertet, {none} ohne Score, {time.time() - t:.1f}s")
print("Höchste Scores (sollten niedrig sein):")
for s, p in scores[:8]:
    print(f"  {s:.3f}  {p}")
print("Über 0.5:", sum(1 for s, _ in scores if s > 0.5))
# 1796977617
