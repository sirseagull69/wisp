"""Holt im GitHub-Build das passende EMBER2024-Benchmarkmodell (PE, gut/böse) nach model/wisp.model."""
import shutil
import sys
from pathlib import Path

out = Path("model")
out.mkdir(exist_ok=True)
try:
    import lightgbm as lgb
    from huggingface_hub import hf_hub_download, list_repo_files
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from engine.ember.features import PEFeatureExtractor
    dim = PEFeatureExtractor().dim
except Exception as e:
    (out / "MODEL_INFO.txt").write_text(f"KI-Modell: Import-Fehler {e!r}\n", encoding="utf-8")
    print("Import-Fehler", repr(e))
    sys.exit(0)

REPO = "joyce8/EMBER2024-benchmark-models"
SKIP = ("family", "behavior", "tag", "apk", "elf", "pdf", "ovr", "group")

log = []
def say(*a):
    line = " ".join(str(x) for x in a)
    print(line)
    log.append(line)

def finish(msg):
    say(msg)
    (out / "MODEL_INFO.txt").write_text("\n".join(log) + "\n", encoding="utf-8")
    sys.exit(0)  # Build läuft auch ohne Modell weiter – Wisp nutzt dann nur Regeln

try:
    files = [f for f in list_repo_files(REPO) if f.endswith(".model")]
except Exception as e:
    finish(f"KI-Modell: Liste konnte nicht geladen werden: {e!r}")
say("Modelle im Repo:", files, "| Merkmale Extraktor:", dim)
PREFER = ["EMBER2024_PE.model", "EMBER2024_all.model"]
def rank(name):
    return (PREFER.index(name) if name in PREFER else 99, name)
chosen, info = None, []
for f in sorted(files, key=rank):
    if any(s in f.lower() for s in SKIP):
        continue
    try:
        p = hf_hub_download(repo_id=REPO, filename=f)
        b = lgb.Booster(model_file=p)
        ok = b.num_feature() == dim and b.num_model_per_iteration() == 1
        info.append(f"{f}: {b.num_feature()} Merkmale, {b.num_model_per_iteration()} Klassen, {'passt' if ok else 'passt nicht'}")
    except Exception as e:
        ok = False
        info.append(f"{f}: Fehler {e!r}")
    say(info[-1])
    if ok:
        chosen = (f, p)
        break
if not chosen:
    finish("KI-Modell: kein passendes PE-Modell gefunden")
shutil.copy(chosen[1], out / "wisp.model")
(out / "MODEL_INFO.txt").write_text(
    f"KI-Modell: {chosen[0]} aus {REPO} (EMBER2024, Apache-2.0)\n\n" + "\n".join(log) + "\n", encoding="utf-8")
print("Gewählt:", chosen[0])
