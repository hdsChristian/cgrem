## CGRem
- **Folder:** `C:\Users\insta\OneDrive - HDS Pty Ltd\CGRem`; GitHub hdsChristian/cgrem (private), origin also pushes to GitLab.
- **What:** Christian's own read-only SQL Server MCP server (Python, mcp 2.x, pyodbc) giving Claude Code read access to Arctech PROD, HDSDWH and both sandboxes, as login Christian.Garcia-Read. Guard (SELECT-only plus #temp/@table, linked-server reads allowlisted, PROD TOP/WHERE rule), timeouts (120 s query, 5 s lock), always-rolled-back session, CSV for big results, JSONL audit. README.md holds the detail.
- **Not here:** the HDS Production/Sandbox MCP servers (hosted, not ours); DWH objects (ArctechxClaude); Arctech fixes and reports (Code). CGRem holds the tool only; findings (inventory, notes) go to the project that owns the subject.
- **Now (30 Nov 2026):** live on all four servers (first PROD query ran 30 Nov: HDS-SQL-2022 is 2022 CU15-GDR, DWH CU10, both sandboxes RTM). Same day, Christian's call: no per-query approval. The PROD confirmation (elicit and the Windows box) is removed from the code, and the ask rule on mcp__cgrem__run_query is out of ~/.claude/settings.json, with hds-mcp.md updated to match.
- **Open:** nothing.
