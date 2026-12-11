"""Runtime path resolution for source checkouts and frozen desktop bundles."""

from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller / frozen standalone bundle."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def bundle_root() -> Path:
    """Return the root directory containing bundled data assets (e.g. models/)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent.parent


def default_models_dir() -> Path:
    """Locate the models/ directory across source checkouts and frozen bundles."""
    candidates = [
        bundle_root() / "models",
        Path(__file__).resolve().parent.parent / "models",
        Path(__file__).resolve().parent / "models",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]
