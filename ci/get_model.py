"""Holt im GitHub-Build das passende EMBER2024-Benchmarkmodell (PE, gut/böse) nach model/wisp.model."""
import shutil
import sys
from pathlib import Path

import lightgbm as lgb
from huggingface_hub import hf_hub_download, list_repo_files

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine.ember.features import PEFeatureExtractor  # noqa: E402

REPO = "joyce8/EMBER2024-benchmark-models"
SKIP = ("family", "behavior", "tag", "apk", "elf", "pdf", "ovr", "group")
out = Path("model")
out.mkdir(exist_ok=True)
dim = PEFeatureExtractor().dim

files = [f for f in list_repo_files(REPO) if f.endswith(".model")]
print("Modelle im Repo:", files)
def rank(name):
    n = name.lower()
    return (any(s in n for s in SKIP), "pe" not in n and "win" not in n and "all" not in n, n)
chosen, info = None, []
for f in sorted(files, key=rank):
    if any(s in f.lower() for s in SKIP):
        continue
    p = hf_hub_download(repo_id=REPO, filename=f)
    b = lgb.Booster(model_file=p)
    ok = b.num_feature() == dim and b.num_model_per_iteration() == 1
    info.append(f"{f}: {b.num_feature()} Merkmale, {'passt' if ok else 'passt nicht'}")
    print(info[-1])
    if ok:
        chosen = (f, p)
        break
if not chosen:
    sys.exit("Kein passendes PE-Modell gefunden")
shutil.copy(chosen[1], out / "wisp.model")
(out / "MODEL_INFO.txt").write_text(
    f"KI-Modell: {chosen[0]} aus {REPO} (EMBER2024, Apache-2.0)\n\n" + "\n".join(info) + "\n", encoding="utf-8")
print("Gewählt:", chosen[0])
