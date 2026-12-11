"""KI-Stufe von Wisp: EMBER2024-Merkmale (pefile) + LightGBM-Modell.

Merkmal-Code: engine/ember/features.py aus EMBER2024 (Apache-2.0, siehe engine/ember/LICENSE).
Das Modell (model/wisp.model) legt der GitHub-Build automatisch dazu.
"""
import sys
from pathlib import Path

BASE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
MODEL_DIR = BASE / "model"
MAX_BYTES = 12 * 1024 * 1024   # größere Dateien: nur Heuristik (Merkmale dauern sonst zu lange)


class AI:
    def __init__(self):
        self.model = None
        self.extractor = None
        self.error = None
        self.name = None
        self.last_error = None
        files = sorted(MODEL_DIR.glob("*.model")) + sorted(MODEL_DIR.glob("*.txt"))
        files = [f for f in files if f.name != "MODEL_INFO.txt" and not f.name.startswith("HIER")]
        if not files:
            self.error = "Kein KI-Modell installiert"
            return
        try:
            import lightgbm as lgb
            from .ember.features import PEFeatureExtractor
            self.extractor = PEFeatureExtractor()
            booster = lgb.Booster(model_file=str(files[0]))
            if booster.num_feature() != self.extractor.dim:
                raise RuntimeError(f"Modell passt nicht ({booster.num_feature()} statt {self.extractor.dim} Merkmale)")
            self.model, self.name = booster, files[0].stem
        except Exception as e:
            self.model, self.error = None, f"KI-Modell konnte nicht geladen werden: {e}"

    def score(self, path: Path):
        """Wahrscheinlichkeit 0..1, dass die Datei Schadsoftware ist – oder None, wenn nicht anwendbar."""
        if not self.model:
            return None
        try:
            if path.stat().st_size > MAX_BYTES:
                return None
            data = path.read_bytes()
            if data[:2] != b"MZ":
                return None
            import numpy as np
            vec = np.array(self.extractor.feature_vector(data), dtype=np.float32)
            return float(self.model.predict([vec])[0])
        except Exception as e:
            self.last_error = repr(e)
            return None
