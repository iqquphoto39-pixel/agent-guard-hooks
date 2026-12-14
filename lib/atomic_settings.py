"""Atomic, compare-before-replace writes for hook configuration files."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
from typing import Iterator


@contextmanager
def settings_lock(path: Path) -> Iterator[None]:
    """Acquire a non-blocking cooperative lock alongside a configuration file."""
    lock_path = path.with_name(path.name + ".write.lock")
    with lock_path.open("a+b") as handle:
        handle.seek(0)
        if not handle.read(1):
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        acquired = False
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
            yield
        finally:
            if acquired:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _bytes_or_none(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _write_synced(handle, data: bytes) -> None:
    handle.write(data)
    handle.flush()
    os.fsync(handle.fileno())


def atomic_write_settings(path: Path, data: bytes, *, expected: bytes | None) -> Path | None:
    """Atomically replace a settings file only if its current bytes match expected.

    Returns the backup file path when replacing an existing file, or None if unchanged.
    Raises RuntimeError if the file changed concurrently.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with settings_lock(path):
        if _bytes_or_none(path) != expected:
            raise RuntimeError("Settings changed concurrently; reread before retry")
        if data == expected:
            return None
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=path.parent,
                prefix=path.name + ".tmp-",
                delete=False,
            ) as handle:
                temporary = Path(handle.name)
                _write_synced(handle, data)
            backup: Path | None = None
            if expected is not None:
                with tempfile.NamedTemporaryFile(
                    dir=path.parent,
                    prefix=path.name + ".bak-",
                    delete=False,
                ) as handle:
                    backup = Path(handle.name)
                    _write_synced(handle, expected)
            if _bytes_or_none(path) != expected:
                raise RuntimeError("Settings changed concurrently; original retained")
            os.replace(temporary, path)
            temporary = None
            return backup
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
