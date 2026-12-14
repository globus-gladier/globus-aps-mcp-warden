import json
import sys
from pathlib import Path
from typing import Any, Protocol


class AuditSink(Protocol):
    def emit(self, event: dict[str, Any]) -> None:
        """Record one event. Raise if it could not be recorded."""


class JsonlSink:
    """One JSON object per line, appended and flushed per event. Never writes to stdout, which is
    the protocol channel for stdio MCP servers."""

    def __init__(self, path: Path | None = None) -> None:
        self._file = path.open("a", encoding="utf-8") if path else None

    def emit(self, event: dict[str, Any]) -> None:
        stream = self._file or sys.stderr
        stream.write(json.dumps(event, default=str) + "\n")
        stream.flush()
