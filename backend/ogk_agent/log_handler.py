from __future__ import annotations

import logging
import os
import re
from collections import deque
from pathlib import Path

_LOG_ENTRY_BOUNDARY_RE = re.compile(r"(?m)^(?=\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
_WARNING_OR_ERROR_TAG_RE = re.compile(r"\[(WARNING|ERROR|CRITICAL)\]")


class TailWarningErrorFileHandler(logging.Handler):
    """Stores strictly the N newest WARNING/ERROR/CRITICAL entries in agent_service.log."""

    def __init__(
        self,
        filename: Path | str,
        *,
        max_entries: int = 3,
        encoding: str = "utf-8",
    ) -> None:
        super().__init__(level=logging.WARNING)
        self.filename = Path(filename)
        self.max_entries = max(1, int(max_entries))
        self.encoding = encoding
        self._entries: deque[str] = deque(maxlen=self.max_entries)
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.filename.exists():
            return
        try:
            raw = self.filename.read_text(encoding=self.encoding, errors="replace")
        except OSError:
            return
        chunks = [
            chunk.strip("\r\n")
            for chunk in _LOG_ENTRY_BOUNDARY_RE.split(raw)
            if chunk.strip()
        ]
        filtered = [c for c in chunks if _WARNING_OR_ERROR_TAG_RE.search(c)]
        self._entries.extend(filtered[-self.max_entries :])
        expected = ("\n".join(self._entries) + "\n") if self._entries else ""
        if raw != expected:
            self._write_entries()

    def _write_entries(self) -> None:
        self.filename.parent.mkdir(parents=True, exist_ok=True)
        content = ("\n".join(self._entries) + "\n") if self._entries else ""
        tmp_path = self.filename.with_name(f".{self.filename.name}.tmp")
        try:
            tmp_path.write_text(content, encoding=self.encoding)
            os.replace(tmp_path, self.filename)
        except OSError:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            self.filename.write_text(content, encoding=self.encoding)

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < logging.WARNING:
            return
        try:
            msg = self.format(record).rstrip("\r\n")
            if not msg:
                return
            self.acquire()
            try:
                self._entries.append(msg)
                self._write_entries()
            finally:
                self.release()
        except Exception:
            self.handleError(record)
