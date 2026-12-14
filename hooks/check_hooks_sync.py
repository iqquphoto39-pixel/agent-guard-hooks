#!/usr/bin/env python3
"""SessionStart hook and CI check: detect drift between live hooks and canonical Git hooks.

In hook mode (default), never runs git fetch and always exits 0 so a session is not blocked.
In CI mode (--ci), exits 1 on drift or errors and prints plain text diagnostics.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    format_context_injection,
    read_stdin_json,
    write_json,
)

LIVE_DEFAULT = Path(__file__).resolve().parent
EXCLUDE_DIRS = frozenset({"tests", "__pycache__", ".git", ".venv"})
EXCLUDE_SUFFIXES = frozenset({".pyc", ".pyo", ".bak"})
EXCLUDE_NAMES = frozenset({".DS_Store", "Thumbs.db"})


def _included(rel: str) -> bool:
    p = PurePosixPath(rel)
    return not (
        bool(set(p.parts[:-1]) & EXCLUDE_DIRS)
        or p.name in EXCLUDE_NAMES
        or p.suffix in EXCLUDE_SUFFIXES
    )


def _digest(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def _collect(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}

    def fail_on_walk_error(error: OSError) -> None:
        raise error

    for dirpath, dirnames, filenames in os.walk(root, onerror=fail_on_walk_error):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if _included(rel):
                out[rel] = _digest(p.read_bytes())
    return out


def _git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip() or "git command failed")
    return proc.stdout


def _top_level(path: Path) -> Path:
    return Path(os.fsdecode(_git(path, "rev-parse", "--show-toplevel").strip()))


def _tree(repo: Path, ref: str, tree_path: str = "hooks") -> dict[str, str]:
    prefix = tree_path.strip("/") + "/"
    entries = _git(repo, "ls-tree", "-r", "-z", "--full-tree", ref, "--", prefix)
    out: dict[str, str] = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        _mode, kind, oid = meta.split(b" ", 2)
        if kind != b"blob":
            continue
        decoded_path = os.fsdecode(raw_path)
        if not decoded_path.startswith(prefix):
            continue
        rel = decoded_path[len(prefix):]
        if _included(rel):
            out[rel] = _digest(_git(repo, "cat-file", "blob", oid.decode("ascii")))
    return out


def _compare_maps(canonical: dict[str, str], live: dict[str, str]) -> dict[str, object]:
    return {
        "mismatch": sorted(k for k in canonical.keys() & live.keys() if canonical[k] != live[k]),
        "live_only": sorted(live.keys() - canonical.keys()),
        "canonical_only": sorted(canonical.keys() - live.keys()),
        "symlinked": False,
    }


def compare_dirs(canonical: Path, live: Path) -> dict[str, object]:
    if canonical.resolve() == live.resolve() and live.exists():
        return {"mismatch": [], "live_only": [], "canonical_only": [], "symlinked": True}
    return _compare_maps(_collect(canonical), _collect(live))


def has_drift(result: dict[str, object]) -> bool:
    return bool(result["mismatch"] or result["live_only"] or result["canonical_only"])


def format_report(result: dict[str, object], canonical: object, live: Path) -> str:
    lines = [
        "[check_hooks_sync] Drift detected between canonical and live hooks.",
        f"  canonical: {canonical}",
        f"  live: {live}",
    ]
    for key, label in (
        ("mismatch", "Hash mismatch"),
        ("live_only", "Live only (not in canonical)"),
        ("canonical_only", "Canonical only (missing from live)"),
    ):
        items = result[key]
        if items:
            lines.append(f"  {label}:")
            lines.extend(f"    - {name}" for name in items)
    return "\n".join(lines)


def _git_drift_details(
    repo: Path,
    live: Path,
    canonical_ref: str,
    tree_path: str,
    canonical_map: dict[str, str],
    live_map: dict[str, str],
) -> list[str]:
    details: list[str] = []
    try:
        live_repo = _top_level(live)
        expected_live = (live_repo / tree_path.strip("/")).resolve()
        if live.resolve() != expected_live:
            raise RuntimeError("live directory is not the repository hook tree")
        head_map = _tree(live_repo, "HEAD", tree_path)
        if has_drift(_compare_maps(head_map, live_map)):
            details.append("  Uncommitted local changes exist in the live hooks directory.")
        if has_drift(_compare_maps(canonical_map, head_map)):
            head = _git(live_repo, "rev-parse", "HEAD").strip().decode("ascii")
            ref = _git(repo, "rev-parse", canonical_ref).strip().decode("ascii")

            def is_ancestor(first: str, second: str) -> int:
                return subprocess.run(
                    ["git", "-C", str(repo), "merge-base", "--is-ancestor", first, second],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                ).returncode

            behind = is_ancestor(head, ref)
            ahead = is_ancestor(ref, head)
            if behind == 0 and head != ref:
                details.append(f"  Local HEAD is behind {canonical_ref} (git pull recommended).")
            elif ahead == 0 and head != ref:
                details.append(f"  Local HEAD is ahead of {canonical_ref} (unmerged hook commits).")
            elif behind == 1 and ahead == 1:
                details.append(f"  Local HEAD and {canonical_ref} have diverged.")
            else:
                details.append("  Local HEAD differs from canonical ref (relationship unknown).")
    except (OSError, RuntimeError):
        details.append("  Unable to inspect live Git HEAD to classify drift origin.")
    return details


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", action="store_true", help="Exit 1 on drift or error; plain text output")
    parser.add_argument("--plain", action="store_true", help="Emit plain text instead of hook JSON")
    parser.add_argument("--canonical", type=Path, help="Compare against a directory instead of Git")
    parser.add_argument("--canonical-ref", default="origin/main", help="Git ref to compare against")
    parser.add_argument("--tree-path", default="hooks", help="Subdirectory inside Git tree (default: hooks)")
    parser.add_argument("--repo", type=Path, help="Git repository containing canonical ref")
    parser.add_argument("--live", type=Path, default=LIVE_DEFAULT, help="Live hooks directory to inspect")
    args = parser.parse_args(argv)

    payload: dict | None = None
    if not args.ci and not args.plain and not sys.stdin.isatty():
        payload = read_stdin_json()

    try:
        if not args.live.is_dir() or (args.canonical is not None and not args.canonical.is_dir()):
            raise RuntimeError("directory missing")

        details: list[str] = []
        if args.canonical is not None:
            result = compare_dirs(args.canonical, args.live)
            canonical_label: object = args.canonical
        else:
            repo = args.repo or _top_level(args.live)
            tree_norm = args.tree_path.strip("/")
            canonical_label = f"{repo} @ {args.canonical_ref}:{tree_norm}/"
            canonical_map = _tree(repo, args.canonical_ref, tree_norm)
            live_map = _collect(args.live)
            result = _compare_maps(canonical_map, live_map)
            if has_drift(result):
                details = _git_drift_details(
                    repo, args.live, args.canonical_ref, tree_norm, canonical_map, live_map
                )

        if has_drift(result):
            text = format_report(result, canonical_label, args.live)
            if details:
                text = text + "\n" + "\n".join(details)
            if args.ci or args.plain or payload is None:
                print(text)
            else:
                runtime = detect_runtime(payload)
                write_json(format_context_injection(runtime, "SessionStart", text))
            return 1 if args.ci else 0

        if args.ci:
            print("[check_hooks_sync] OK: live hooks match canonical source.")
        elif payload is not None:
            write_json({})
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        if args.ci:
            print(f"[check_hooks_sync] ERROR: {exc}")
            return 1
        if payload is not None:
            write_json({})
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
