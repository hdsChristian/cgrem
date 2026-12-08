# CGRem architecture

CGRem is a small Python program on each user's own PC (Christian's first). Claude Code starts it when a
session opens and talks to it over stdin/stdout (the MCP "stdio" transport). It is
not a service that sits waiting on a port: when the session closes, it stops.

## The big picture

```mermaid
flowchart LR
    subgraph Laptop["The user's PC"]
        CC["Claude Code session"]
        subgraph CGRem["CGRem process (uv run cgrem)"]
            SRV["server.py<br/>7 MCP tools"]
            GRD["guard.py<br/>SQL checker"]
            CFG["config.py + config.toml<br/>servers, links"]
            DB["db.py<br/>connect, read-only check,<br/>session settings, rollback"]
            CAT["catalog.py<br/>fixed browse SQL"]
            RES["results.py<br/>rows inline or CSV"]
            AUD["audit.py<br/>JSONL log"]
        end
        KR[("Windows Credential Manager<br/>one CGRem password per server")]
        OUT[("%LOCALAPPDATA%\\CGRem<br/>out\\*.csv, audit\\queries.jsonl")]
    end

    subgraph Net["HDS network (ODBC 18, encrypted)"]
        PROD[("prod: HDS-SQL-2022<br/>172.31.1.12")]
        DWH[("dwh: HDS-SQL-DWH<br/>172.31.1.100")]
        SBX[("sandbox: MASK-SQL-2022<br/>172.31.1.152")]
        SDWH[("sandbox_dwh: MASK-SQL-DWH<br/>172.31.1.247")]
        OLD[("172.31.1.87<br/>old PROD, never")]
    end

    CC <-->|"stdio (JSON-RPC)"| SRV
    SRV --> GRD
    SRV --> CAT
    SRV --> DB
    SRV --> RES
    SRV --> AUD
    GRD --> CFG
    DB --> CFG
    CFG --> KR
    RES --> OUT
    AUD --> OUT
    DB -->|"the user's own -Read login"| PROD & DWH & SBX & SDWH
    DWH -.->|"[PROD] link"| PROD
    SBX -.->|"[172.31.1.12] link"| PROD
    PROD -.->|"[172.31.1.100] link"| DWH
    SBX -.->|"[172.31.1.247] link"| SDWH
    SDWH -.->|"[172.31.1.152] link"| SBX
    PROD -.-x|"blocked by guard"| OLD
```

Solid lines are CGRem's own connections. Dotted lines are linked servers: the query
goes to one server, which reads the other on CGRem's behalf, as the account its
default mapping uses (see the README's linked-server table).

## What each piece does

| File | Job |
|---|---|
| `cgrem/server.py` | The MCP server. Declares the tools Claude sees and wires the others together. Expected failures are raised as `ToolError` so Claude gets the real message. |
| `cgrem/guard.py` | Reads Claude's SQL before anything is sent. Allows SELECT-type statements plus `#temp` / `@table` writes, checks linked-server names against the allowlist, re-checks the SQL inside `OPENQUERY`, and requires TOP or WHERE on anything that reads live PROD. Returns a verdict with the reason. |
| `cgrem/config.py`, `config.toml`, `local.toml` | The four servers (host, default database, which links each may use), the user's login (from their own git-ignored `local.toml`), the names that count as live PROD, and the never-reach list (.87). Passwords come from the keyring, never from a file. |
| `cgrem/db.py` | Opens the ODBC connection with autocommit off, checks the login has no write rights in that database (refuses if it does), sets READ UNCOMMITTED, a 5 s lock timeout and LOW deadlock priority, and always rolls back and closes at the end. |
| `cgrem/catalog.py` | The fixed SQL behind the browse tools (databases, objects, columns, indexes, definitions). Fixed and parameterised, so it skips the guard. |
| `cgrem/results.py` | Runs the batch and collects every result set: up to 200 rows inline, otherwise the full result streams to a CSV with a 20-row preview. |
| `cgrem/audit.py` | Appends one JSON line per tool call: server, database, SQL, guard verdict, `touches_prod`, outcome, rows, time. |
| `cgrem/paths.py` | Where the CSVs and the audit log live (`%LOCALAPPDATA%\CGRem`, outside OneDrive and git). |
| `cgrem/set_password.py` | `uv run cgrem-set-password <key>`: prompts for the password and saves it in Credential Manager. |
| `sql/Create_Login_CGRemReader.sql` | Creates one person's login on each server with server-level read grants only. |
| `sql/Probe_LinkedServers_CGRem.sql` | Read-only probe of each server's linked servers and their mappings. |
| `tests/` | Offline tests for the guard and config (no server needed). |

## The tools

| Tool | What it does | Goes through the guard? |
|---|---|---|
| `list_servers` | Lists the four servers from `config.toml` | No database call |
| `ping` | Connects and reports the login's rights | Fixed SQL |
| `list_databases`, `list_objects`, `describe_table`, `get_definition` | Browse the catalog | Fixed SQL |
| `run_query` | Runs Claude's own T-SQL | Yes |

## One `run_query`, step by step

```mermaid
sequenceDiagram
    participant C as Claude Code
    participant S as server.py
    participant G as guard.py
    participant D as db.py
    participant Q as SQL Server
    participant A as audit + CSV

    C->>S: run_query(server_key, database, sql)
    S->>G: check(sql, policy for that server)
    alt refused
        G-->>S: not allowed + reason
        S->>A: log "blocked"
        S-->>C: ToolError(reason)
    else allowed
        G-->>S: allowed, touches_prod, linked servers
        S->>D: open_readonly()
        D->>Q: connect as the user's -Read login
        D->>Q: permission check (refuse if any write right)
        D->>Q: READ UNCOMMITTED, LOCK_TIMEOUT 5000, DEADLOCK_PRIORITY LOW
        S->>Q: run the batch (120 s timeout)
        Q-->>S: result sets
        S->>A: small: inline / big: CSV + preview
        S->>D: close_rollback()
        D->>Q: ROLLBACK, close
        S->>A: log "ok" with rows, ms, touches_prod
        S-->>C: JSON result
    end
```

## Layers of safety, outside in

1. **The login.** Each user's `-Read` login only has server-level read grants
   (CONNECT ANY DATABASE, SELECT ALL USER SECURABLES, VIEW ANY DEFINITION,
   VIEW SERVER STATE). The database itself refuses writes.
2. **The read-only check.** Every connection checks the login's rights first and
   refuses to run if any write right shows up.
3. **The guard.** Refuses anything that isn't a read, any link not on the list,
   anything reaching .87, and PROD reads without TOP or WHERE. This is the only
   thing keeping a linked-server query to reads, since the far server sees a
   different account.
4. **The session.** READ UNCOMMITTED (holds no shared locks), gives up after 5 s
   on a lock, always loses a deadlock, 120 s per query.
5. **The rollback.** Autocommit is off and every connection ends in ROLLBACK.
6. **The audit log.** Every call is written down, with `touches_prod` flagged.

There's no per-query approval (Christian's call, 30 Nov 2026). See the README.
