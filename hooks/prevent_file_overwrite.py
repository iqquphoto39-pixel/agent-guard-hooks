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

# Plain ``>file``, ``1>file``, ``&>file`` and ``>|file`` overwrite; ``>>``, ``2>`` and
# fd duplications such as ``2>&1`` do not.
REDIRECT_PATTERN = re.compile(
    r"(?:(?<![>\d<])|(?<![>\d<]\d)(?<=\b1)|(?<=&))>(?!>)\|?\s*"
    r"(?P<target>\"[^\"]+\"|'[^']+'|[^\s|;&<>]+)",
)
COPY_MOVE_CMDS = frozenset({"cp", "copy", "mv", "move", "copy-item", "move-item"})
POWERSHELL_WRITE_CMDS = frozenset({"out-file", "set-content"})
LEADING_WRAPPERS = frozenset({"sudo", "command", "builtin", "exec", "nohup", "time", "env"})
SEGMENT_SPLIT = re.compile(r"(?:&&|\|\||;|\||\r?\n|(?<![&>])&(?![&>]))")
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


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


def _clean(token: str) -> str:
    return token.strip().strip("\"'")


def _segment_targets(tokens: list[str]) -> list[str]:
    """Return overwrite targets for one tokenized command segment."""
    idx = 0
    while idx < len(tokens) and (
        ASSIGNMENT.match(tokens[idx]) or _clean(tokens[idx]).lower() in LEADING_WRAPPERS
    ):
        idx += 1
    tokens = tokens[idx:]
    if not tokens:
        return []
    cmd_name = _clean(tokens[0]).replace("\\", "/").rsplit("/", 1)[-1].lower()
    args = tokens[1:]
    lowered = [a.lower() for a in args]

    if cmd_name == "tee":
        if any(a in ("-a", "--append", "-ia", "-ai") for a in lowered):
            return []
        return [_clean(a) for a in args if not a.startswith("-")]

    if cmd_name == "sed":
        in_place = any(
            a == "--in-place" or a.startswith("--in-place=")
            or (a.startswith("-") and not a.startswith("--") and "i" in a[1:])
            for a in args
        )
        if not in_place:
            return []
        return [_clean(a) for a in args if not a.startswith("-")]

    if cmd_name == "dd":
        return [_clean(a[3:]) for a in args if a.lower().startswith("of=")]

    if cmd_name in POWERSHELL_WRITE_CMDS:
        if any(a.startswith("-append") for a in lowered):
            return []
        path_flags = ("-filepath", "-path", "-literalpath")
        for i, a in enumerate(lowered):
            if a in path_flags and i + 1 < len(args):
                return [_clean(args[i + 1])]
        positionals = [a for a in args if not a.startswith("-")]
        return [_clean(positionals[0])] if positionals else []

    if cmd_name in COPY_MOVE_CMDS:
        target_dir = None
        sources: list[str] = []
        skip = False
        for i, a in enumerate(args):
            if skip:
                skip = False
                continue
            low = a.lower()
            if low in ("-t", "--target-directory") and i + 1 < len(args):
                target_dir = _clean(args[i + 1])
                skip = True
            elif low.startswith("--target-directory="):
                target_dir = _clean(a.split("=", 1)[1])
            elif a.startswith("-"):
                continue
            else:
                sources.append(_clean(a))
        if target_dir is not None:
            base = target_dir.rstrip("/\\")
            return [f"{base}/{src.replace(chr(92), '/').rsplit('/', 1)[-1]}" for src in sources]
        if len(sources) >= 2:
            return [sources[-1]]
    return []


def extract_shell_overwrite_targets(command: str) -> list[str]:
    """Return candidate destination file paths overwritten by redirection or copy/move."""
    targets: list[str] = []
    for match in REDIRECT_PATTERN.finditer(command):
        target = match.group("target").strip().strip("\"'")
        if target and not target.startswith("-"):
            targets.append(target)

    for seg in SEGMENT_SPLIT.split(command):
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, comments=False, posix=False)
        except ValueError:
            tokens = seg.split()
        targets.extend(t for t in _segment_targets(tokens) if t)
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
