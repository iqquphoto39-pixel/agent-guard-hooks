"""Tests for lib/atomic_settings.py and validation of examples/*.json."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.atomic_settings import atomic_write_settings  # noqa: E402


def test_atomic_write_create_update_noop_and_conflict(tmp_path):
    target = tmp_path / "settings.json"
    v1 = b'{"hooks": {}}\n'
    v2 = b'{"hooks": {"PreToolUse": []}}\n'

    # Initial creation
    bak1 = atomic_write_settings(target, v1, expected=None)
    assert bak1 is None
    assert target.read_bytes() == v1

    # No-op when data equals expected
    assert atomic_write_settings(target, v1, expected=v1) is None

    # Update creates backup of previous bytes
    bak2 = atomic_write_settings(target, v2, expected=v1)
    assert bak2 is not None and bak2.read_bytes() == v1
    assert target.read_bytes() == v2

    # Stale snapshot rejected without clobbering file
    with pytest.raises(RuntimeError, match="changed concurrently"):
        atomic_write_settings(target, b"{}\n", expected=v1)
    assert target.read_bytes() == v2


def test_examples_are_valid_json_and_reference_existing_hooks():
    examples_dir = ROOT / "examples"
    files = sorted(examples_dir.glob("*.json"))
    assert len(files) == 3

    hook_ref = re.compile(r"hooks/([A-Za-z0-9_]+\.py)")
    for cfg_path in files:
        raw = cfg_path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        assert isinstance(parsed, dict)
        referenced = hook_ref.findall(raw)
        assert referenced, f"No hook scripts referenced in {cfg_path.name}"
        for script_name in referenced:
            assert (ROOT / "hooks" / script_name).is_file(), f"Missing hook: {script_name}"

    agy_cfg = json.loads((examples_dir / "antigravity-hooks.json").read_text(encoding="utf-8"))
    post_tool_matchers = [g.get("matcher") for g in agy_cfg["agent-guard-hooks"]["PostToolUse"]]
    assert post_tool_matchers == ["read_file"]
