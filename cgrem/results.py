"""Runs a batch on an open session and shapes every result set for Claude.

Small results come back inline. A result set over INLINE_MAX_ROWS is written in
full to a CSV in %LOCALAPPDATA%\\CGRem\\out, and Claude gets the path, the row
count and the first PREVIEW_ROWS rows. Rows are streamed, never all held in memory.
"""
import csv
import datetime as dt
import decimal
import uuid

import pyodbc

from . import paths

INLINE_MAX_ROWS = 200        # more than this goes to CSV
PREVIEW_ROWS = 20            # rows shown inline when a result goes to CSV
INLINE_CELL_MAX = 500        # long text cut in the inline view only; the CSV keeps it all
CSV_MAX_ROWS = 5_000_000     # safety stop so a runaway result can't fill the disk
FETCH_BATCH = 2_000


def _value(v):
    """Turn a SQL value into something JSON and CSV can carry."""
    if v is None or isinstance(v, (int, float, bool, str)):
        return v
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray)):
        return "0x" + bytes(v).hex().upper()
    if isinstance(v, uuid.UUID):
        return str(v).upper()
    return str(v)


def _inline(v):
    v = _value(v)
    if isinstance(v, str) and len(v) > INLINE_CELL_MAX:
        return v[:INLINE_CELL_MAX] + f"... [{len(v)} chars]"
    return v


def _messages(cur) -> list[str]:
    # PRINT output and informational messages for the current result set.
    out = []
    for _, text in getattr(cur, "messages", None) or []:
        out.append(str(text).split("[SQL Server]")[-1])
    return out


def run_batch(conn: pyodbc.Connection, sql: str, csv_prefix: str) -> dict:
    """Execute sql exactly as given (no parameters) and collect every result set."""
    cur = conn.cursor()
    cur.execute(sql)
    sets, messages, n = [], [], 0
    while True:
        messages += _messages(cur)
        if cur.description:
            n += 1
            sets.append(_collect(cur, f"{csv_prefix}_rs{n}"))
        if not cur.nextset():
            break
    messages += _messages(cur)
    return {"result_sets": sets, "messages": messages}


def _collect(cur, csv_stem: str) -> dict:
    columns = [c[0] or f"(no name {i + 1})" for i, c in enumerate(cur.description)]
    kept: list[list] = []          # rows held for the inline view
    total, writer, f, path, stopped = 0, None, None, None, False
    try:
        while True:
            batch = cur.fetchmany(FETCH_BATCH)
            if not batch:
                break
            for row in batch:
                total += 1
                if writer is None and total <= INLINE_MAX_ROWS:
                    kept.append(list(row))
                    continue
                if writer is None:
                    # Crossed the inline limit: open the CSV and write what we held so far.
                    paths.ensure()
                    path = paths.OUT_DIR / f"{csv_stem}.csv"
                    f = open(path, "w", newline="", encoding="utf-8-sig")
                    writer = csv.writer(f)
                    writer.writerow(columns)
                    writer.writerows([[_value(v) for v in r] for r in kept])
                    kept = kept[:PREVIEW_ROWS]
                writer.writerow([_value(v) for v in row])
                if total >= CSV_MAX_ROWS:
                    stopped = True
                    break
            if stopped:
                break
    finally:
        if f:
            f.close()

    return {
        "columns": columns,
        "row_count": total if not stopped else f"{total} (stopped at the {CSV_MAX_ROWS:,} row safety limit)",
        "rows": [[_inline(v) for v in r] for r in kept],
        "csv": str(path) if path else None,
        "note": (f"Full result in the CSV; first {len(kept)} rows shown." if path else None),
    }
