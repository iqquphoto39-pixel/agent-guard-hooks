#!/usr/bin/env python3
"""Read-only usage summary CLI for agent-guard-hooks metrics.jsonl.

Usage:
  python3 -B hooks/usage_report.py            # Last 24 hours
  python3 -B hooks/usage_report.py --hours 6
  python3 -B hooks/usage_report.py --days 7

Reads AGENT_GUARD_METRICS_PATH if set, otherwise ~/.agent-guard-hooks/metrics.jsonl.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.metrics import metrics_path  # noqa: E402

AGENTS = (("claude", "Claude Code"), ("codex", "Codex CLI"), ("agy", "Antigravity CLI"))
USE_KINDS = frozenset({"skill", "workflow", "rule"})
STOP_ACTIONS = frozenset({"block", "deny"})
STR_FIELDS = ("ts", "agent", "kind", "decided_by", "hook", "source", "action", "session_id", "event")


def _parse_ts(rec: dict) -> datetime | None:
    try:
        dt = datetime.fromisoformat(rec["ts"])
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        return None


def _clean_text(text: str) -> bool:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _valid_record(rec: object) -> bool:
    return isinstance(rec, dict) and all(
        isinstance(rec[key], str) and _clean_text(rec[key])
        for key in STR_FIELDS
        if key in rec and rec[key] is not None
    )


def read_window(path: Path, cutoff: datetime) -> tuple[list[tuple[datetime, dict]], int]:
    """Read all lines in path, returning records at/after cutoff and count of unreadable lines."""
    rows: list[tuple[datetime, dict]] = []
    bad = 0
    with path.open("rb") as handle:
        for raw in handle:
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode("utf-8"))
                ts = _parse_ts(rec) if _valid_record(rec) else None
            except Exception:
                bad += 1
                continue
            if ts is None:
                bad += 1
                continue
            if ts >= cutoff:
                rows.append((ts, rec))
    return rows, bad


def summarize(
    rows: list[tuple[datetime, dict]],
    bad: int,
    label: str,
    place: str,
    note: str = "",
) -> list[str]:
    hook_runs: dict[str, int] = {a: 0 for a, _ in AGENTS}
    hook_blocks: dict[str, int] = {a: 0 for a, _ in AGENTS}
    uses: dict[str, Counter] = {a: Counter() for a, _ in AGENTS}
    deciders: dict[str, Counter] = {a: Counter() for a, _ in AGENTS}
    unknown_agent = 0

    for _ts, rec in rows:
        agent = str(rec.get("agent") or "").lower()
        if agent not in hook_runs:
            unknown_agent += 1
            continue
        kind = rec.get("kind") or "hook"
        if kind in USE_KINDS:
            uses[agent][rec.get("hook") or "?"] += 1
            if rec.get("decided_by"):
                deciders[agent][rec["decided_by"]] += 1
        else:
            hook_runs[agent] += 1
            if rec.get("action") in STOP_ACTIONS:
                hook_blocks[agent] += 1

    out = [f"Usage summary ({label})", f"Source: {place}"]
    if note:
        out.append(note)
    for agent, display in AGENTS:
        out.append(f"- {display}")
        out.append(f"  hooks: {hook_runs[agent]} runs ({hook_blocks[agent]} blocked)")
        total = sum(uses[agent].values())
        top = ", ".join(f"{name}={cnt}" for name, cnt in uses[agent].most_common(5))
        line = f"  skills/workflows/rules: {total}"
        if top:
            line += f" ({top})"
        out.append(line)
        if deciders[agent]:
            by_str = ", ".join(f"{k}={v}" for k, v in deciders[agent].most_common())
            out.append(f"  decided_by: {by_str}")
    out.append(f"Unreadable lines: {bad} | Unknown agent rows: {unknown_agent}")
    return out[:25]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Display a compact hook and skill usage summary.")
    parser.add_argument("--hours", type=float, help="Lookback window in hours (default: 24)")
    parser.add_argument("--days", type=float, help="Lookback window in days")
    args = parser.parse_args(argv)

    hours = args.hours if args.hours else (args.days * 24 if args.days else 24.0)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    label = f"last {hours:g}h" if hours < 48 else f"last {hours / 24:g}d"

    path = metrics_path()
    try:
        place = "~/" + path.resolve().relative_to(Path.home().resolve()).as_posix()
    except (ValueError, OSError):
        place = path.name

    rows: list[tuple[datetime, dict]] = []
    bad = 0
    note = ""
    try:
        if path.is_file():
            rows, bad = read_window(path, cutoff)
        else:
            note = "No metrics file found yet."
    except OSError as exc:
        note = f"Could not read metrics file ({exc.__class__.__name__})."

    sys.stdout.write("\n".join(summarize(rows, bad, label, place, note)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
