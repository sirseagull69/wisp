"""Prüfung auf mehrere Prozessorkerne verteilen (Python rechnet in einem Prozess nur auf einem Kern)."""
import os

_scanner = None


def _init(threshold):
    global _scanner
    from .scanner import Scanner
    _scanner = Scanner(use_ai=True)
    _scanner.threshold = threshold


def _scan(path):
    from pathlib import Path
    try:
        return _scanner.scan(Path(path))
    except Exception as e:
        return {"file": Path(path).name, "path": str(path), "verdict": "nicht lesbar", "score": 0,
                "reasons": [str(e)], "engine": [], "hash": None}


def workers():
    n = os.cpu_count() or 2
    return max(1, min(6, n - 1))


def make(threshold):
    from concurrent.futures import ProcessPoolExecutor
    return ProcessPoolExecutor(max_workers=workers(), initializer=_init, initargs=(threshold,))
