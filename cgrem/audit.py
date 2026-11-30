"""One JSON line per tool call in %LOCALAPPDATA%\\CGRem\\audit\\queries.jsonl.

Records what ran, where, the guard's verdict, whether you approved it, and how
it went. Never the result rows.
"""
import json
import time
from datetime import datetime, timezone

from . import paths


def write(entry: dict) -> None:
    paths.ensure()
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
    with open(paths.AUDIT_DIR / "queries.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str, ensure_ascii=False) + "\n")


class Timer:
    def __init__(self) -> None:
        self.start = time.perf_counter()

    @property
    def ms(self) -> int:
        return int((time.perf_counter() - self.start) * 1000)
