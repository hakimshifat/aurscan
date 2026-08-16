"""Content-addressed cache for reproducible metadata and scan artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any


class CacheError(RuntimeError):
    pass


class ContentCache:
    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or Path.home() / ".cache" / "aurscan").expanduser()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def key(self, namespace: str, value: str) -> str:
        return hashlib.sha256(f"{namespace}\0{value}".encode()).hexdigest()

    def put_json(self, namespace: str, value: str, payload: Any) -> Path:
        key = self.key(namespace, value)
        destination = self.root / f"{key}.json"
        fd, temporary = tempfile.mkstemp(prefix=f".{key}.", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, destination)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
        return destination

    def get_json(self, namespace: str, value: str, *, max_bytes: int = 8 * 1024 * 1024) -> Any | None:
        path = self.root / f"{self.key(namespace, value)}.json"
        if not path.is_file() or path.is_symlink() or path.stat().st_size > max_bytes:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CacheError("cache entry is corrupt") from exc
