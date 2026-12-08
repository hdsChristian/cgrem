# How CGRem was built

Built 26 to 30 Nov 2026 by Christian with Claude Code (Opus, with the guard and the
login script handed to the Fable agent). It was done one step at a time, each step
explained and tested before the next.

## The name

CGRem is Christian's initials plus Remote: CG + Rem.

## Why

Christian wanted read access to every database on Arctech PROD, the DWH and both
sandboxes from his own laptop, for scoping and probing, without going through the
hosted HDS MCP servers. Tim's shared setup was a guide only; CGRem is its own build.

## Step 1: connect

- Python project under `OneDrive\CGRem`, managed with `uv`. The virtualenv lives
  outside OneDrive at `%LOCALAPPDATA%\CGRem\.venv` (`UV_PROJECT_ENVIRONMENT`) so
  OneDrive doesn't sync thousands of package files.
- Libraries: `mcp` 2.x (its server class is `MCPServer`; the old `FastMCP` module
  name is gone in 2.x), `pyodbc` with ODBC Driver 18, and `keyring`.
- `config.toml` lists the four servers. Passwords go into Windows Credential Manager
  with `uv run cgrem-set-password <key>`, never into a file.
- First tools: `list_servers` and `ping`. `ping` runs a permission check that
  reports any write right the login has.

## Step 2: the guard

- The rules from the hosted `execute_archtech_sql` were carried over: SELECT-type
  statements only, PROD reads need TOP or WHERE.
- Christian allowed `#temp` tables and `@table` variables, keeping the TOP/WHERE rule
  for UPDATE/DELETE on them.
- No 1,000-row cap: big results go to a CSV in `%LOCALAPPDATA%\CGRem\out` instead,
  with a 5M-row safety stop.
- `guard.py` is a lexer plus statement whitelist (about 1,300 lines, 600+ offline tests).

## Step 3: the login

- `sql/Create_Login_ChristianGarciaRead.sql` (now `Create_Login_CGRemReader.sql`) created `Christian.Garcia-Read` on each
  server with server-level grants only: CONNECT ANY DATABASE, SELECT ALL USER
  SECURABLES, VIEW ANY DEFINITION, and VIEW SERVER STATE (Christian asked for it, for
  DMV probing). The script sets a throwaway password; the real one is typed in SSMS
  and then saved to Credential Manager.
- Christian wanted linked-server queries too. `sql/Probe_LinkedServers_CGRem.sql`
  showed each server's links and how they map. Decision: ride on the default
  mappings, change nothing on the linked servers, and let the guard allow only the
  links listed per server. 172.31.1.87 (old PROD, decommissioned) goes on a
  never-reach list. A read through `[PROD]` or `[172.31.1.12]` counts as a PROD read
  wherever it was sent.

## Step 4: query and browse

- Browse tools with fixed SQL: `list_databases`, `list_objects`, `describe_table`,
  `get_definition`.
- `run_query` for Claude's own SQL: guard, then a read-only session (READ UNCOMMITTED,
  5 s lock timeout, LOW deadlock priority, 120 s query timeout), then ROLLBACK.
- Every call goes to the JSONL audit log in `%LOCALAPPDATA%\CGRem\audit`.
- Registered in Claude Code at user scope, so every project can use it:

  ```powershell
  claude mcp add --scope user --env UV_PROJECT_ENVIRONMENT="$env:LOCALAPPDATA\CGRem\.venv" cgrem '--' uv run --quiet --frozen --project "$env:USERPROFILE\OneDrive - HDS Pty Ltd\CGRem" cgrem
  ```

  The `'--'` has to be quoted in PowerShell 5.1 or it gets swallowed.
- Tested live on all four servers on 30 Nov 2026 (HDS-SQL-2022 2022 CU15-GDR, the
  DWH CU10, both sandboxes RTM).

## Approval: added, then removed

- At first every `run_query` stopped for Christian's approval: a Claude Code ask
  rule, plus a second PROD confirmation inside CGRem. The desktop app doesn't support
  MCP elicitation, so that confirmation fell back to a Windows Yes/No box.
- On 30 Nov 2026 Christian found the prompts hard to read and decided to drop them:
  the session decides when to run a query. The confirmation code was removed, the
  ask rule taken out of `~/.claude/settings.json`, and `~/.claude/rules/hds-mcp.md`
  now says CGRem needs no asking. The safeguards are the ones in ARCHITECTURE.md.

## Lessons from the build

- Raise expected errors as `ToolError`. Anything else reaches Claude only as
  "Error executing tool", hiding the real message.
- Keep config errors out of any confirmation step, or a missing setting looks like a
  refused confirmation.
- In PowerShell 5.1, `git commit -F -` doesn't work; write the message to a file and
  use `--file`.

## Where things live

| What | Where |
|---|---|
| Code, config, docs | `OneDrive\CGRem` (git) |
| Virtualenv | `%LOCALAPPDATA%\CGRem\.venv` |
| Big results, audit log | `%LOCALAPPDATA%\CGRem\out`, `%LOCALAPPDATA%\CGRem\audit` |
| Passwords | Windows Credential Manager, `CGRem/<key>` |
| Findings from queries | the project that owns the subject, e.g. ArctechxClaude |

## Shared with Jeff (9 Dec 2026)

- So others can run their own copy, the login moved out of `config.toml` into a
  git-ignored `local.toml` (template `local.example.toml`), and CGRem refuses to
  connect until it is filled in.
- The login script became a template: `@Login` is set at the top, the script refuses
  the placeholder and any name not ending in `-Read`, and the CREATE LOGIN and GRANTs
  use QUOTENAME. Each person gets their own login so the servers show who ran what.
- The README has the set-up steps for a new person.
