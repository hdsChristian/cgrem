# CGRem

Christian's local, read-only SQL Server MCP server for Claude Code. It connects as
the SQL login `Christian.Garcia-Read` and checks every batch with a guard
(`cgrem/guard.py`) before anything is sent.

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): diagrams of the components and of one query's path.
- [docs/HOW_IT_WAS_BUILT.md](docs/HOW_IT_WAS_BUILT.md): the build, step by step, and the decisions along the way.

## Servers

| Key | Server | Address | Default database |
|---|---|---|---|
| `prod` | HDS-SQL-2022, Arctech PROD | 172.31.1.12 | HDSRouting-V2 |
| `dwh` | HDS-SQL-DWH | 172.31.1.100 | HDSDWH |
| `sandbox` | MASK-SQL-2022, Arctech sandbox | 172.31.1.152 | HDSRouting-SandBox |
| `sandbox_dwh` | MASK-SQL-DWH, sandbox DWH | 172.31.1.247 | HDSDWH-Sandbox |

They are set in `config.toml`. Passwords are not: each one is in Windows Credential
Manager (`uv run cgrem-set-password <key>`). The login is created by
`sql/Create_Login_ChristianGarciaRead.sql`, whose header explains the password steps.

## Linked servers

A linked server lets a query on one server read from another. CGRem allows that
only for the links listed per server in `config.toml` (`linked_servers`), and only
to read.

| Sent to | Link | Reaches | Arrives there as | Live PROD |
|---|---|---|---|---|
| `dwh` | `[PROD]` | Arctech PROD | Reports-Reader | yes |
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
