"""Helpers for skipping commercial-only or compiler-only tests in minimal/public checkouts."""

from __future__ import annotations

from pathlib import Path

import pytest
from gk.kernel.licensing import get_license_status


def has_pro_module(module_id: str) -> bool:
    """Return True when ``module_id`` is licensed (or running in private source dev mode)."""
    st = get_license_status()
    return bool(st.valid and ("*" in st.modules or module_id in st.modules))


def require_pro_module(module_id: str) -> None:
    """Skip the current test when running without a license covering ``module_id``."""
    if not has_pro_module(module_id):
        pytest.skip(f"requires commercial license for '{module_id}' (config/license.gk)")


def require_compiler(root: Path) -> None:
    """Skip the current test when the external RuSTy plc compiler is unavailable."""
    import compiler_probe

    if not compiler_probe.compiler_status(compiler_probe.find_compiler(root)).get("ok"):
        pytest.skip("plc compiler unavailable")
