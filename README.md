# CGRem

A local, read-only SQL Server MCP server for Claude Code, built by Christian. Each
person runs their own copy on their own PC and connects as their own read-only SQL
login (e.g. `Christian.Garcia-Read`). Every batch is checked by a guard
(`cgrem/guard.py`) before anything is sent.

The name is Christian's initials plus Remote: CG + Rem.

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): diagrams of the components and of one query's path.
- [docs/HOW_IT_WAS_BUILT.md](docs/HOW_IT_WAS_BUILT.md): the build, step by step, and the decisions along the way.

## Servers

| Key | Server | Address | Default database |
|---|---|---|---|
| `prod` | HDS-SQL-2022, Arctech PROD | 172.31.1.12 | HDSRouting-V2 |
| `dwh` | HDS-SQL-DWH | 172.31.1.100 | HDSDWH |
| `sandbox` | MASK-SQL-2022, Arctech sandbox | 172.31.1.152 | HDSRouting-SandBox |
| `sandbox_dwh` | MASK-SQL-DWH, sandbox DWH | 172.31.1.247 | HDSDWH-Sandbox |

They are set in `config.toml`, which everyone shares. Your login is in `local.toml`
(git-ignored, your own) and your passwords are in Windows Credential Manager
(`uv run cgrem-set-password <key>`). Logins are created by
`sql/Create_Login_CGRemReader.sql`, whose header explains the password steps.

## Setting up for a new person

You need the VPN, [uv](https://docs.astral.sh/uv/), Microsoft ODBC Driver 18 for SQL
Server and Claude Code.

1. **Your login.** A sysadmin (you, if you are one) sets `@Login` in
   `sql/Create_Login_CGRemReader.sql` to `Firstname.Lastname-Read` and runs it on the
   four servers, sandbox first and PROD last, then sets the password in SSMS as the
   script's header explains. If someone else sets it for you, they pass it to you
   through the password manager, never by chat or email. Its grants are broad on
   purpose: it reads every table, view and definition in every database (`admin` and
   `msdb` included) and the DMVs, but can't write or run procedures.
2. **Get the code.** Clone the repo anywhere you like. A folder outside OneDrive is
   simplest; if it is inside, keep the virtualenv out of it as below.
3. **Your login in CGRem.** Copy `local.example.toml` to `local.toml` and put your
   login in it. CGRem refuses to connect until you do.
4. **Install and store the passwords**, in PowerShell in the CGRem folder:

   ```powershell
   $env:UV_PROJECT_ENVIRONMENT = "$env:LOCALAPPDATA\CGRem\.venv"
   uv sync
   uv run cgrem-set-password sandbox
   uv run cgrem-set-password sandbox_dwh
   uv run cgrem-set-password dwh
   uv run cgrem-set-password prod
   ```

5. **Register it in Claude Code** (user scope, so every project can use it). Put your
   own clone's path after `--project`:

   ```powershell
   claude mcp add --scope user --env UV_PROJECT_ENVIRONMENT="$env:LOCALAPPDATA\CGRem\.venv" cgrem '--' uv run --quiet --frozen --project "C:\path\to\cgrem" cgrem
   ```

   The `'--'` has to be quoted in PowerShell 5.1 or it gets swallowed.
6. **Check it.** Start a new Claude Code session and ask it to ping each server
   with CGRem. Each should report your login and `ReadOnly` true.

Your results (CSV) and audit log stay on your PC, in `%LOCALAPPDATA%\CGRem`.
Read "No per-query approval" below before you start: your Claude will run queries
without asking you, PROD included.

## Linked servers

A linked server lets a query on one server read from another. CGRem allows that
only for the links listed per server in `config.toml` (`linked_servers`), and only
to read.

| Sent to | Link | Reaches | Arrives there as | Live PROD |
|---|---|---|---|---|
| `dwh` | `[PROD]` | Arctech PROD | Reports-Reader | yes |
| `dwh` | `[BILLINGMYSQL]` | the billing MySQL (`new_schema`, 172.31.1.81) | MySQL user `dwh`, or a read-only user Christian maps instead | no |
| `prod` | `[172.31.1.100]` | the DWH | Reports-Reader | no |
| `sandbox` | `[172.31.1.12]` | Arctech PROD | Reports-Reader | yes |
| `sandbox` | `[172.31.1.247]` | sandbox DWH | Christian.Garcia | no |
| `sandbox_dwh` | `[172.31.1.152]` | Arctech sandbox | Archive-Reader | no |

There are two ways to write the query:

- A four-part name: `SELECT TOP 10 * FROM PROD.[HDSRouting-V2].dbo.Run`.
- `OPENQUERY([PROD], N'...')`, which runs the string on the far server. Use it when
  the query needs table hints or joins several tables. The guard reads the string
  as SQL too: it must be one SELECT, optionally after SET options such as
  `SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;`.

Things to know:

- **The far server doesn't see the read-only login.** It sees the account in the
  "Arrives there as" column, with that account's rights. Nothing was changed on the
  linked servers (Christian's decision, 30 Nov 2026), so the guard is the only thing
  keeping a linked query to reads. Outside CGRem, the login can do through a link
  whatever that account can do.
- **PROD rules follow the data.** A query that reaches live PROD through `[PROD]` or
  `[172.31.1.12]` needs a TOP or WHERE just as it would on `prod`, and it is flagged
  (`touches_prod`, in the audit log), even when it was sent to the sandbox or the DWH. The names that count as live PROD are `prod_linked_servers`
  in `config.toml`.
- **`[BILLINGMYSQL]` lets in only mapped logins.** Unlike the other links, it has
  no catch-all mapping: a login gets through only if the DWH has a login mapping
  for it on that link. `Christian.Garcia-Read` needs its own, which Christian adds
  by hand on the DWH. Read it with `OPENQUERY(BILLINGMYSQL, '...')`. The string is
  MySQL (MSDASQL + MySQL ODBC), so write `LIMIT 5`, not `TOP 5`. The guard still
  checks the string as one SELECT, as for any OPENQUERY.
- **A query to MySQL has no comments, backslashes or quoted names.** MySQL reads
  some text differently from T-SQL: it runs what is inside `/*! ... */`, its `--`
  needs a space after it, its `/*` comments don't nest, `#` starts a comment, and
  `\'` doesn't end a string. Any of those could hide a write from the guard, so
  for a link on the `mysql_linked_servers` list in `config.toml` the guard refuses
  comments, `\`, `#`, backticks and `[names]` outside a string, and a backslash
  inside one. It also refuses `FOR SHARE`, `LOCK IN SHARE MODE` (locking reads) and
  `LOAD_FILE()`. `SHOW TABLES` isn't a SELECT; read `information_schema.tables`.
- **172.31.1.87 is never reachable.** It is the old PROD server, decommissioned.
  HDS-SQL-2022 still has a link to it, so it is on the `never_linked_servers` list,
  which wins over everything else.
- **Always refused:** writing through a link, a link that isn't on the list,
  `OPENROWSET`, `OPENDATASOURCE`, `EXEC ... AT`, and going on from inside an
  OPENQUERY to a third server.
- **What the guard can't see:** a view or synonym that reads through a linked server
  looks like a local object. If one reads live PROD, it is not flagged and gets no
  TOP / WHERE check.

To allow or remove a link, edit `linked_servers` for that server in `config.toml`.

## No per-query approval

Since 30 Nov 2026 (Christian's decision) `run_query` runs without asking: no Claude
Code prompt and no confirmation box, PROD included. The safeguards are the read-only
login, the guard, the timeouts (15 s to connect, 5 s waiting on a lock, 120 s per
query), LOW deadlock priority, READ UNCOMMITTED, the rollback, and the audit log,
which records every query with `touches_prod`.

## Tests

```
$env:UV_PROJECT_ENVIRONMENT = "$env:LOCALAPPDATA\CGRem\.venv"
uv run pytest
```

They run offline. Nothing in `tests/` connects to a server.
