"""Host-side loader for the guest dynamic checker used in tests.

The live analysis path copies sandbox/analysis_agent/dynamic.py into the VM.
Windows must not execute samples; the guest module refuses non-POSIX hosts.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from app.core.config import ROOT

_MODULE = None


def load_guest_dynamic():
    global _MODULE
    if _MODULE is not None:
        return _MODULE
    path = ROOT / "sandbox" / "analysis_agent" / "dynamic.py"
    spec = importlib.util.spec_from_file_location("sentinel_guest_dynamic", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Guest dynamic checker is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _MODULE = module
    return module
