"""The MCP server Claude Code starts.

Tools
  list_servers, ping                    step 1
  list_databases, list_objects,
  describe_table, get_definition        browse the catalog (fixed SQL, no guard needed)
  run_query                             Claude's SQL: guard, PROD confirmation, then run

Every database call runs on a read-only-checked session inside a transaction
that is always rolled back.
"""
import json
from datetime import datetime

import anyio
import pyodbc
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import NoBackChannelError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from . import audit, catalog, config, confirm, db, guard, results

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

server = MCPServer(
    name="cgrem",
    instructions=(
        "Read-only SQL access to Arctech PROD ('prod'), the data warehouse ('dwh') and "
        "their sandboxes. Use only when Christian asks for it. Arctech PROD is a live "
        "system: keep queries narrow with TOP/WHERE. Show the exact SQL before running it. "
        "Queries that touch PROD ask Christian to confirm before they run."
    ),
)


def _fail(e: Exception) -> ToolError:
    """Turn an expected failure into a message Claude can read."""
    if isinstance(e, pyodbc.Error):
        msg = " ".join(str(a) for a in e.args[1:]) or str(e)
        return ToolError(msg.split("[SQL Server]")[-1].strip())
    return ToolError(str(e))


def _run_fixed(server_key: str, database: str | None, sql: str, params: tuple = ()) -> list[dict]:
    """Run one of CGRem's own catalog queries and return rows as dicts."""
    s = config.get_server(server_key)
    conn = db.open_readonly(s, database)
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, (results._value(v) for v in row))) for row in cur.fetchall()]
    finally:
        db.close_rollback(conn)


async def _fixed(tool: str, server_key: str, database: str | None, sql: str, params: tuple = ()) -> str:
    t = audit.Timer()
    try:
        rows = await anyio.to_thread.run_sync(_run_fixed, server_key, database, sql, params)
    except (ValueError, pyodbc.Error, db.NotReadOnly) as e:
        audit.write({"tool": tool, "server": server_key, "database": database, "outcome": "error",
                     "error": str(e)[:500], "ms": t.ms})
        raise _fail(e) from e
    audit.write({"tool": tool, "server": server_key, "database": database, "outcome": "ok",
                 "rows": len(rows), "ms": t.ms})
    return json.dumps(rows, indent=1, default=str)


# ---------------------------------------------------------------- step 1 tools

@server.tool(annotations=READ_ONLY)
def list_servers() -> str:
    """List the SQL Servers CGRem knows about, and whether each is set up yet."""
    out = []
    for s in config.load_servers().values():
        out.append({
            "server": s.key,
            "label": s.label,
            "default_database": s.default_database,
            "configured": "CHANGE_ME" not in (s.host, s.login),
        })
    return json.dumps(out, indent=2)


@server.tool(annotations=READ_ONLY)
def ping(server_key: str, database: str | None = None) -> str:
    """Connect to a server and report the login's permissions in one database.

    server_key: from list_servers. database: defaults to the server's default database.
    ReadOnly is false if the login has any write rights there.
    """
    try:
        s = config.get_server(server_key)
        conn = db.connect(s, database)
    except (ValueError, pyodbc.Error) as e:
        raise _fail(e) from e
    try:
        return json.dumps(db.check_permissions(conn), indent=2, default=str)
    except pyodbc.Error as e:
        raise _fail(e) from e
    finally:
        conn.close()


# ---------------------------------------------------------------- browse tools

@server.tool(annotations=READ_ONLY)
async def list_databases(server_key: str) -> str:
    """List the databases on a server, their state, and whether the login can open them."""
    return await _fixed("list_databases", server_key, "master", catalog.LIST_DATABASES)


@server.tool(annotations=READ_ONLY)
async def list_objects(
    server_key: str,
    database: str,
    kind: str = "tables",
    schema: str | None = None,
    name_like: str | None = None,
) -> str:
    """List tables, views, procs or functions in a database (up to 1,000).

    kind: tables | views | procs | functions | all. name_like: a LIKE pattern, e.g. '%Run%'.
    Tables include a row count.
    """
    if kind not in catalog.KIND_TYPES:
        raise ToolError(f"kind must be one of: {', '.join(catalog.KIND_TYPES)}")
    types = ", ".join(f"'{t}'" for t in catalog.KIND_TYPES[kind])  # fixed values, not user input
    sql = catalog.LIST_OBJECTS.format(types=types)
    return await _fixed("list_objects", server_key, database, sql, (schema, schema, name_like, name_like))


@server.tool(annotations=READ_ONLY)
async def describe_table(server_key: str, database: str, object_name: str) -> str:
    """Show a table's or view's columns, types and indexes. object_name like 'dbo.Run'."""
    cols = await _fixed("describe_table", server_key, database, catalog.DESCRIBE_COLUMNS, (object_name,))
    if cols == "[]":
        raise ToolError(f"No table or view named {object_name} in {database} (or no access to it).")
    idx = await _fixed("describe_table", server_key, database, catalog.DESCRIBE_INDEXES, (object_name,))
    return f'{{"columns": {cols},\n"indexes": {idx}}}'


@server.tool(annotations=READ_ONLY)
async def get_definition(server_key: str, database: str, object_name: str) -> str:
    """Show the source of a view, procedure, function or trigger. object_name like 'rpt.PickAvailability'."""
    return await _fixed("get_definition", server_key, database, catalog.GET_DEFINITION,
                        (object_name, object_name, object_name))


# ---------------------------------------------------------------- run_query

class ProdConfirm(BaseModel):
    run: bool = Field(default=False, description="Tick to run this query against live Arctech PROD")


async def _confirm_prod(ctx: Context, label: str, database: str, sql: str) -> tuple[str, str]:
    """Ask Christian to confirm a PROD query. Returns (answer, via).

    answer is 'yes', 'no' or 'timeout'. The client's own box (elicit) comes first. A
    client on the 2026 protocol can't be asked mid-call (NoBackChannelError), so then
    the Windows box on the desktop asks instead. Any other failure propagates and the
    query is refused.
    """
    try:
        result = await ctx.elicit(f"Run this on Arctech PROD?\n\nFrom: {label}, database {database}\n\n{sql}",
                                  ProdConfirm)
    except NoBackChannelError:
        text = confirm.message(label, database, sql)
        return await anyio.to_thread.run_sync(confirm.ask, text), "windows_box"
    accepted = result.action == "accept" and result.data is not None and result.data.run
    return ("yes" if accepted else "no"), "elicit"


def _execute(server_key: str, database: str | None, sql: str) -> dict:
    s = config.get_server(server_key)
    conn = db.open_readonly(s, database)
    try:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return results.run_batch(conn, sql, f"{stamp}_{server_key}")
    finally:
        db.close_rollback(conn)


@server.tool(annotations=READ_ONLY)
async def run_query(server_key: str, database: str, sql: str, ctx: Context) -> str:
    """Run a read-only T-SQL batch and return every result set.

    Only SELECT-type SQL is allowed (plus #temp tables and @table variables); the
    guard explains any refusal. On prod, each SELECT on a table needs TOP or WHERE.
    Queries that touch Arctech PROD (directly or through a linked server) ask
    Christian to confirm first. Small results come back inline; big ones are saved
    in full to a CSV and the path is returned. Everything is rolled back afterwards.
    """
    t = audit.Timer()
    entry = {"tool": "run_query", "server": server_key, "database": database, "sql": sql}

    try:
        s = config.get_server(server_key)
    except ValueError as e:
        audit.write({**entry, "outcome": "error", "error": str(e)[:300], "ms": t.ms})
        raise _fail(e) from e

    # The guard gets this server's linked-server allowlist and the names that lead to PROD.
    verdict = guard.check(sql, config.guard_policy(s))
    touches_prod = verdict.touches_prod
    entry.update(guard_allowed=verdict.allowed, guard_reason=verdict.reason or None,
                 linked_servers=verdict.linked_servers or None, touches_prod=touches_prod)
    if not verdict.allowed:
        audit.write({**entry, "outcome": "blocked", "ms": t.ms})
        raise ToolError(verdict.reason)

    if touches_prod:
        try:
            answer, via = await _confirm_prod(ctx, s.label, database, sql)
        except Exception as e:  # no confirmation box available means no PROD query
            audit.write({**entry, "outcome": "not_confirmed", "error": str(e)[:300], "ms": t.ms})
            raise ToolError(
                "Not run: CGRem couldn't ask Christian to confirm a PROD query "
                f"({type(e).__name__}). PROD queries need that confirmation."
            ) from e
        entry.update(approved=answer == "yes", confirm_via=via, confirm_answer=answer)
        if answer != "yes":
            audit.write({**entry, "outcome": "declined", "ms": t.ms})
            if answer == "timeout":
                raise ToolError(f"Not run: no answer to the PROD confirmation within {confirm.TIMEOUT_S} s.")
            raise ToolError("Not run: Christian declined this PROD query.")

    try:
        out = await anyio.to_thread.run_sync(_execute, server_key, database, sql)
    except (ValueError, pyodbc.Error, db.NotReadOnly) as e:
        audit.write({**entry, "outcome": "error", "error": str(e)[:500], "ms": t.ms})
        raise _fail(e) from e

    audit.write({**entry, "outcome": "ok", "ms": t.ms,
                 "rows": [rs["row_count"] for rs in out["result_sets"]],
                 "csv": [rs["csv"] for rs in out["result_sets"] if rs["csv"]]})
    return json.dumps(out, indent=1, default=str, ensure_ascii=False)


def main() -> None:
    server.run("stdio")


if __name__ == "__main__":
    main()
