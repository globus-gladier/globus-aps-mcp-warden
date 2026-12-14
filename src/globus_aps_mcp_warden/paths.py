"""Lexical matching of slash-separated paths against allowed parent directories.

This is deliberately string-only: it never touches a file system, so it cannot see symlinks or
what a collection's own server would do with a path. It is a guard on what a caller *asks for*.
"""

from typing import Any


def segments(path: Any) -> tuple[str, ...] | None:
    """The segments of an absolute path, or None if it can't be judged safely.

    Repeated and trailing slashes and `.` segments mean nothing, so they are dropped. A `..`
    segment is refused rather than resolved, because what it means is up to the other end.
    `~` is kept as an ordinary name, so `/~/x` matches only a rule that spells out `/~/`.
    """
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        return None
    parts = tuple(s for s in path.split("/") if s not in ("", "."))
    return None if ".." in parts else parts


def within(path: tuple[str, ...], parent: tuple[str, ...]) -> bool:
    """Whether `path` is `parent` itself or below it, comparing whole segments (case-sensitive)."""
    return path[: len(parent)] == parent
