"""Where CGRem keeps its local files: outside OneDrive, because results can hold
customer names and addresses, and the audit log holds every query run."""
import os
from pathlib import Path

LOCAL_ROOT = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CGRem"
OUT_DIR = LOCAL_ROOT / "out"        # CSV files for big results
AUDIT_DIR = LOCAL_ROOT / "audit"    # queries.jsonl


def ensure() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
