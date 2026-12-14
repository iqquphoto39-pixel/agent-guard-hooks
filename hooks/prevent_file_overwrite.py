#!/usr/bin/env python3
"""PreToolUse hook: prevent overwriting existing non-empty files in protected paths.

Useful when multiple agent sessions share a directory (for example task files, ADRs,
or runbooks). Allows creating new files, writing into 0-byte reserved files, partial
edits via Edit/edit_file, and shell appends (>>). Denies whole-file overwrites via
Write/write_file or shell redirection/copy/move commands.

Configuration via environment variables (no-op if neither is set):
  AGENT_GUARD_PROTECT_OVERWRITE_GLOBS  Comma-separated glob patterns (e.g. "tasks/*.md,adr/*.md").
  AGENT_GUARD_PROTECT_OVERWRITE_DIRS   Comma-separated directory paths whose files are protected.
"""
from __future__ import annotations

import fnmatch
import os
import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.hook_io import (  # noqa: E402
    detect_runtime,
    extract_cwd,
    extract_file_path,
    extract_shell_command,
    extract_tool_name,
    format_pre_tool_deny,
    is_shell_tool,
    is_write_tool,
    read_stdin_json,
    write_json,
)

GLOBS_ENV = "AGENT_GUARD_PROTECT_OVERWRITE_GLOBS"
DIRS_ENV = "AGENT_GUARD_PROTECT_OVERWRITE_DIRS"

REDIRECT_PATTERN = re.compile(
    r"(?:(?<![>\d<])>(?!>)\s*|(?:\b(?:Out-File|Set-Content)\b[^|;&\r\n]*?(?:-FilePath|-Path)?\s+))"
    r"(?P<target>\"[^\"]+\"|'[^']+'|[^\s|;&<>]+)",
    re.IGNORECASE,
)
COPY_MOVE_CMDS = frozenset({"cp", "copy", "mv", "move", "copy-item", "move-item"})


def _parse_csv_env(name: str) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _normalize_path(raw_path: str, cwd: str = "") -> Path:
    text = raw_path.strip().strip("\"'")
    if text.startswith("/") and len(text) > 2 and text[2] == "/" and text[1].isalpha() and os.name == "nt":
        text = f"{text[1]}:{text[2:]}"
    expanded = Path(os.path.expanduser(text))
    if not expanded.is_absolute() and cwd:
        expanded = Path(cwd) / expanded
    return expanded


def _has_existing_content(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _matches_protected(path: Path, globs: list[str], dirs: list[str], cwd: str) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    posix_full = resolved.as_posix()
    name = resolved.name

    rel_posix = ""
    if cwd:
        try:
            rel_posix = resolved.relative_to(Path(cwd).resolve()).as_posix()
        except (ValueError, OSError):
            rel_posix = ""

    for pattern in globs:
        pat = pattern.replace("\\", "/")
        if (
            fnmatch.fnmatch(name, pat)
            or fnmatch.fnmatch(posix_full, pat)
            or fnmatch.fnmatch(posix_full, f"*/{pat}")
            or (rel_posix and fnmatch.fnmatch(rel_posix, pat))
        ):
            return True

    for d in dirs:
        try:
            dir_resolved = _normalize_path(d, cwd).resolve()
            resolved.relative_to(dir_resolved)
            return True
        except (ValueError, OSError):
            continue
    return False


def extract_shell_overwrite_targets(command: str) -> list[str]:
    """Return candidate destination file paths overwritten by redirection or copy/move."""
    targets: list[str] = []
    for match in REDIRECT_PATTERN.finditer(command):
        target = match.group("target").strip().strip("\"'")
        if target and not target.startswith("-"):
            targets.append(target)

    for seg in re.split(r"(?:&&|\|\||;|\||\r?\n)", command):
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, comments=False, posix=False)
        except ValueError:
            tokens = seg.split()
        if len(tokens) < 3:
            continue
        cmd_name = tokens[0].strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if cmd_name not in COPY_MOVE_CMDS:
            continue
        positionals = [t.strip("\"'") for t in tokens[1:] if not t.startswith("-")]
        if len(positionals) >= 2:
            targets.append(positionals[-1])
    return targets


def check_payload(payload: dict) -> dict:
    """Evaluate a PreToolUse payload and return {} or a formatted deny response."""
    globs = _parse_csv_env(GLOBS_ENV)
    dirs = _parse_csv_env(DIRS_ENV)
    if not globs and not dirs:
        return {}

    tool_name = extract_tool_name(payload)
    cwd = extract_cwd(payload)
    runtime = detect_runtime(payload)

    candidates: list[str] = []
    if is_write_tool(tool_name):
        target = extract_file_path(payload)
        if target:
            candidates.append(target)
    elif is_shell_tool(tool_name):
        cmd = extract_shell_command(payload)
        if cmd:
            candidates.extend(extract_shell_overwrite_targets(cmd))
    else:
        return {}

    for raw_target in candidates:
        path = _normalize_path(raw_target, cwd)
        if _matches_protected(path, globs, dirs, cwd) and _has_existing_content(path):
            reason = (
                f"[prevent_file_overwrite] Blocked overwriting existing non-empty file '{raw_target}'. "
                "Create a new file name or apply a targeted edit after reading the existing contents."
            )
            return format_pre_tool_deny(runtime, reason)
    return {}


def main() -> int:
    payload = read_stdin_json()
    if payload is None:
        write_json({})
        return 0
    write_json(check_payload(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
