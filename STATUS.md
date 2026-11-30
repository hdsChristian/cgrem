## CGRem
- **Folder:** `C:\Users\insta\OneDrive - HDS Pty Ltd\CGRem`; local git only, no remote yet.
- **What:** Christian's own read-only SQL Server MCP server (Python, mcp 2.x, pyodbc) giving Claude Code read access to Arctech PROD, HDSDWH and both sandboxes, as login Christian.Garcia-Read. Guard (SELECT-only plus #temp/@table, linked-server reads allowlisted, PROD TOP/WHERE rule), always-rolled-back session, PROD confirmation box, CSV for big results, JSONL audit. README.md holds the detail.
- **Not here:** the HDS Production/Sandbox MCP servers (hosted, not ours); DWH objects (ArctechxClaude); Arctech fixes and reports (Code).
- **Now (30 Nov 2026):** steps 1 to 4 built, 671 offline tests pass; registered in Claude Code at user scope (cgrem, connected). Not yet run against any server.
- **Open:** Christian runs sql/Create_Login_ChristianGarciaRead.sql on MASK-SQL-2022, MASK-SQL-DWH, HDS-SQL-DWH, HDS-SQL-2022, sets the password in Login Properties, then `uv run cgrem-set-password <key>` per server; first live ping on sandbox; check the PROD confirmation box shows in the desktop app. Global ask rule, hds-mcp.md line and projects.md import are in (30 Nov).
