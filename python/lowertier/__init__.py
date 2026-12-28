"""Locate the native LowerTier programs installed with this distribution."""

import os
from importlib.metadata import version
from pathlib import Path

__version__ = version("lowertier")


def binary_path(name: str = "lowertier") -> Path:
    """Return the absolute path to a bundled command."""
    if name not in ("lowertier", "lowertier-tracker"):
        raise ValueError(f"Unknown LowerTier command: {name}")
    filename = name + (".exe" if os.name == "nt" else "")
    return Path(__file__).resolve().parent / "_bin" / filename
