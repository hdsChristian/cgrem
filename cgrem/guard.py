"""The SQL guard: decides whether a batch of T-SQL may be sent to a server.

    verdict = check(sql, config.guard_policy(server))    # or check(sql, "dwh")
    if not verdict.allowed:
        raise ToolError(verdict.reason)

The read-only login is the real control. This is defence in depth: it refuses
anything that is not plainly a read, so a mistake fails here, with a reason
Claude can act on, before it reaches the server. It never connects to anything
and never changes the SQL; it only reads the text.

How a batch is checked, in order (each step is a section below):

  1. LEXER            Cut the text into tokens. Comments are dropped; strings and
                      [quoted names] become single tokens, so a keyword inside
                      them is never seen as a keyword.
  2. BATCH RULES      Things refused wherever they appear: EXEC, MERGE, GRANT,
                      transactions, lock hints, and any linked server that is
                      not on this server's allowlist.
  3. STATEMENT WALK   Split the batch into statements. Each one must start with
                      an allowed keyword, and every write must target a #temp
                      table or an @table variable.
  4. PROD SCAN RULE   A SELECT that reads a real table on live PROD needs a TOP
                      or a WHERE. That covers the prod server itself and PROD
                      reached through a linked server from anywhere else.

Linked servers: a four-part name (server.database.schema.table) and
OPENQUERY(server, N'...') are allowed only for the servers in the Policy's
allowlist, and only to read. The string inside an OPENQUERY is checked by this
same guard, as the SQL the far server will run. When the far server is MySQL
(the Policy's mysql_linked_servers), everything MySQL reads differently from
T-SQL is refused first: comments, backslashes, # and backticks. See
_check_mysql_text.

When in doubt the guard blocks. A wrong block costs one retry; a wrong allow
could cost a lot more.

Known limits (what this guard does NOT promise):

  * It is not a T-SQL parser. Unusual but legal SQL can be refused (a query that
    starts with a bracket, FOREIGN KEY ... ON DELETE in a #temp table, a column
    whose name is a lock hint such as ROWLOCK).
  * The scan rule is a nudge. WHERE 1 = 1 passes, and so does TOP 1 over a
    COUNT(*) of the whole table. The query timeout is the backstop.
  * The scan rule trusts functions (dbo.fn(...), OPENJSON, STRING_SPLIT) and the
    sys / INFORMATION_SCHEMA schemas; it can't see what a view or function reads.
  * A scalar function called in a SELECT runs whatever its author wrote. SQL
    Server doesn't let functions change data, so that is the server's promise.
  * Words that are not reserved in T-SQL (THROW, ENABLE, SEND, ...) are only
    recognised at the start of a statement. In the middle of one they read as a
    name. None of them work for a read-only login.
  * Through a linked server the query runs as whatever account the link maps
    to, not as the read-only login. The guard is the only thing here that
    keeps a linked query to reads.
  * A view or synonym that reads through a linked server looks like a local
    object. The guard can't tell that it reaches another server.
"""
from dataclasses import dataclass, field

# Servers (the keys in config.toml) that ARE live PROD. SQL sent to one gets the
# scan rule in step 4 and touches_prod = True. (Linked servers that lead to live
# PROD are listed in the Policy instead.)
SCAN_RULE_SERVERS = {"prod"}

# OPTION (MAXDOP n) may ask for at most this many cores. 0 means "all of them".
MAXDOP_LIMIT = 8


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str = ""                                 # empty when allowed
    kinds: list[str] = field(default_factory=list)   # statement kinds found, in order
    linked_servers: list[str] = field(default_factory=list)   # linked servers the SQL reads through
    touches_prod: bool = False                       # runs on prod, or reads live PROD through a linked server


@dataclass(frozen=True)
class Policy:
    """What the guard needs to know about the server the SQL is going to.

    config.guard_policy() builds one from config.toml. The guard itself reads
    no files, so tests can build a Policy by hand.
    """
    server_key: str                                  # "prod", "dwh", "sandbox", ...
    linked_servers: tuple[str, ...] = ()             # linked servers this server may read through
    prod_linked_servers: tuple[str, ...] = ()        # linked-server names that lead to live PROD
    never_linked_servers: tuple[str, ...] = ()       # refused even if someone adds them to the allowlist
    mysql_linked_servers: tuple[str, ...] = ()       # linked servers that lead to MySQL, not SQL Server

    # Linked-server names are compared without regard to letter case: [PROD] = prod.
    def allowed_link(self, name: str) -> str | None:
        """The allowlist's own spelling of `name`, or None when it isn't on the list."""
        for allowed in self.linked_servers:
            if allowed.upper() == name.upper():
                return allowed
        return None

    def is_prod_link(self, name: str) -> bool:
        return name.upper() in {x.upper() for x in self.prod_linked_servers}

    def is_never_link(self, name: str) -> bool:
        return name.upper() in {x.upper() for x in self.never_linked_servers}

    def is_mysql_link(self, name: str) -> bool:
        return name.upper() in {x.upper() for x in self.mysql_linked_servers}


class Blocked(Exception):
    """Raised inside the guard to stop with a reason; check() turns it into a Verdict."""


def check(sql: str, server: "str | Policy") -> Verdict:
    """Decide whether `sql` may be sent to a server.

    `server` is a Policy, or just a server key such as "dwh". A bare key means
    "no linked servers allowed", which is all most tests need.
    """
    policy = server if isinstance(server, Policy) else Policy(server_key=str(server))
    on_prod = policy.server_key.strip().lower() in SCAN_RULE_SERVERS
    checker = None

    def verdict(allowed: bool, reason: str) -> Verdict:
        linked = list(checker.linked) if checker else []
        touches_prod = on_prod or any(policy.is_prod_link(name) for name in linked)
        return Verdict(allowed, reason, checker.kinds if checker else [], linked, touches_prod)

    try:
        if not isinstance(sql, str):
            raise Blocked("the SQL must be text")
        tokens = tokenize(sql)
        if not tokens:
            raise Blocked("nothing to run: the SQL is empty or only comments")
        checker = _Checker(tokens, policy, scan_local=on_prod)
        checker.run()
    except Blocked as stop:
        return verdict(False, f"blocked: {stop}")
    except RecursionError:
        return verdict(False, "blocked: the SQL is nested too deeply for the guard to check")
    except Exception as bug:
        # A bug in the guard must never let SQL through: fail closed and say so.
        return verdict(False, f"blocked: the guard hit an internal error ({type(bug).__name__}: {bug}); "
                              "nothing was sent. Tell Christian")
    return verdict(True, "")


# =============================================================================
# 1. LEXER
# =============================================================================
# Every later rule works on tokens, never on the raw text. That is what makes
# "SELECT 'drop table x'" and "SELECT 1 -- exec" harmless: the string is one
# STRING token and the comment produces no token at all.

WORD = "word"        # a bare word: SELECT, Run, UpdatedDt, @var, #temp, @@ROWCOUNT
QUOTED = "quoted"    # a quoted name: [Update] or "Update". Never a keyword.
STRING = "string"    # 'text' or N'text'
NUMBER = "number"    # 12, 1.5, 1e6, 0x1F
PUNCT = "punct"      # one character: ( ) , ; . = and the operators
END = "end"          # not a real token: what _tok() returns past the last one


@dataclass(frozen=True)
class Token:
    kind: str
    text: str       # WORD: as written. QUOTED: the name inside the quotes. PUNCT: the character.
    upper: str      # WORD: upper-cased, for keyword tests. Empty for every other
                    # kind, so `tok.upper == "DELETE"` can never match [Delete] or 'delete'.
    line: int       # line the token starts on (1-based)
    end_line: int   # line it ends on (strings and quoted names can span lines)


_END = Token(END, "", "", 0, 0)

_DIGITS = "0123456789"
_HEX_DIGITS = "0123456789abcdefABCDEF"
_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_WORD_START = _LETTERS + "_@#$"
_WORD_CHARS = _WORD_START + _DIGITS
_PUNCT_CHARS = "(),;.=<>!+-*/%&|^~:"


def tokenize(sql: str) -> list[Token]:
    """Cut `sql` into tokens. Raises Blocked on anything it can't read with certainty."""
    # Windows (\r\n) and old Mac (\r) line ends all become \n. Only the guard's
    # own copy changes; the text sent to the server is untouched.
    sql = sql.replace("\r\n", "\n").replace("\r", "\n")
    tokens: list[Token] = []
    n = len(sql)
    i = 0
    line = 1
    while i < n:
        c = sql[i]

        # --- whitespace ---
        if c in " \t\n\f\v":
            if c == "\n":
                line += 1
            i += 1
            continue

        # --- line comment: -- to the end of the line ---
        if sql.startswith("--", i):
            while i < n and sql[i] != "\n":
                # If the server treated one of these as a line end and we didn't,
                # the rest of the "comment" would run unseen. Refuse instead.
                if sql[i] in "\v\f\x85  ":
                    raise Blocked(f"unusual line-break character inside the -- comment on line {line}")
                i += 1
            continue

        # --- block comment: /* ... */. T-SQL lets these nest, so count the depth;
        #     stopping at the first */ would end the comment too early or too late. ---
        if sql.startswith("/*", i):
            start_line = line
            depth = 0
            while i < n:
                if sql.startswith("/*", i):
                    depth += 1
                    i += 2
                elif sql.startswith("*/", i):
                    depth -= 1
                    i += 2
                    if depth == 0:
                        break
                else:
                    if sql[i] == "\n":
                        line += 1
                    i += 1
            if depth > 0:
                raise Blocked(f"the /* comment that starts on line {start_line} is never closed")
            continue

        # --- string: '...' or N'...'. A doubled '' inside is one quote, not the end. ---
        if c == "'" or (c in "Nn" and sql.startswith("'", i + 1)):
            start_line = line
            j = i + 1 if c == "'" else i + 2
            while True:
                if j >= n:
                    raise Blocked(f"the string that starts on line {start_line} is never closed")
                if sql[j] == "'":
                    if sql.startswith("'", j + 1):
                        j += 2
                        continue
                    break
                if sql[j] == "\n":
                    line += 1
                j += 1
            tokens.append(Token(STRING, sql[i:j + 1], "", start_line, line))
            i = j + 1
            continue

        # --- quoted name: [name] (]] inside is one ]) or "name" ("" is one ") ---
        if c in '["':
            closer = "]" if c == "[" else '"'
            start_line = line
            name = []
            j = i + 1
            while True:
                if j >= n:
                    raise Blocked(f"the {c}quoted name that starts on line {start_line} is never closed")
                if sql[j] == closer:
                    if sql.startswith(closer, j + 1):
                        name.append(closer)
                        j += 2
                        continue
                    break
                if sql[j] == "\n":
                    line += 1
                name.append(sql[j])
                j += 1
            tokens.append(Token(QUOTED, "".join(name), "", start_line, line))
            i = j + 1
            continue

        # --- number ---
        if c in _DIGITS or (c == "." and i + 1 < n and sql[i + 1] in _DIGITS):
            j = i
            if sql.startswith(("0x", "0X"), i):
                j = i + 2
                while j < n and sql[j] in _HEX_DIGITS:
                    j += 1
            else:
                while j < n and sql[j] in _DIGITS:
                    j += 1
                if j < n and sql[j] == ".":
                    j += 1
                    while j < n and sql[j] in _DIGITS:
                        j += 1
                if j < n and sql[j] in "eE":            # exponent, only when digits follow
                    k = j + 1
                    if k < n and sql[k] in "+-":
                        k += 1
                    if k < n and sql[k] in _DIGITS:
                        while k < n and sql[k] in _DIGITS:
                            k += 1
                        j = k
            # SQL Server accepts "SELECT 1FROM t" and reads "1E" as a number. Rather
            # than copy those corner cases, refuse a number glued to a word, so a
            # keyword can't hide behind a digit.
            if j < n and sql[j] in _WORD_CHARS:
                raise Blocked(f"on line {line} a number runs straight into a word ({sql[i:j + 1]}...): add a space")
            tokens.append(Token(NUMBER, sql[i:j], "", line, line))
            i = j
            continue

        # --- word ---
        if c in _WORD_START:
            j = i + 1
            while j < n and sql[j] in _WORD_CHARS:
                j += 1
            text = sql[i:j]
            tokens.append(Token(WORD, text, text.upper(), line, line))
            i = j
            continue

        # --- punctuation ---
        if c in _PUNCT_CHARS:
            tokens.append(Token(PUNCT, c, "", line, line))
            i += 1
            continue

        # --- anything else is refused ---
        if c in "{}":
            # The ODBC driver rewrites {call proc} into an EXEC before the server sees it.
            raise Blocked(f"curly brackets on line {line}: ODBC escapes such as {{call ...}} are not allowed")
        if ord(c) > 126:
            # Look-alike letters, odd spaces and curly quotes are how a keyword gets
            # past a filter, so outside strings, comments and [brackets] it's ASCII only.
            raise Blocked(
                f"non-ASCII character U+{ord(c):04X} on line {line}, outside a string: "
                "retype it, or put the name in [brackets]"
            )
        raise Blocked(f"unexpected character {c!r} on line {line}")

    return tokens


# =============================================================================
# Word lists
# =============================================================================

# T-SQL reserved words. A reserved word can't be a table name or an alias unless
# it is in [brackets], which is how the guard tells "FROM Run r" (r is an alias)
# from "FROM Run WHERE" (WHERE starts the next clause).
RESERVED = set("""
    ADD ALL ALTER AND ANY AS ASC AUTHORIZATION BACKUP BEGIN BETWEEN BREAK BROWSE BULK BY
    CASCADE CASE CHECK CHECKPOINT CLOSE CLUSTERED COALESCE COLLATE COLUMN COMMIT COMPUTE
    CONSTRAINT CONTAINS CONTAINSTABLE CONTINUE CONVERT CREATE CROSS CURRENT CURRENT_DATE
    CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER CURSOR DATABASE DBCC DEALLOCATE DECLARE
    DEFAULT DELETE DENY DESC DISK DISTINCT DISTRIBUTED DOUBLE DROP DUMP ELSE END ERRLVL
    ESCAPE EXCEPT EXEC EXECUTE EXISTS EXIT EXTERNAL FETCH FILE FILLFACTOR FOR FOREIGN
    FREETEXT FREETEXTTABLE FROM FULL FUNCTION GOTO GRANT GROUP HAVING HOLDLOCK IDENTITY
    IDENTITY_INSERT IDENTITYCOL IF IN INDEX INNER INSERT INTERSECT INTO IS JOIN KEY KILL
    LEFT LIKE LINENO LOAD MERGE NATIONAL NOCHECK NONCLUSTERED NOT NULL NULLIF OF OFF
    OFFSETS ON OPEN OPENDATASOURCE OPENQUERY OPENROWSET OPENXML OPTION OR ORDER OUTER
    OVER PERCENT PIVOT PLAN PRECISION PRIMARY PRINT PROC PROCEDURE PUBLIC RAISERROR READ
    READTEXT RECONFIGURE REFERENCES REPLICATION RESTORE RESTRICT RETURN REVERT REVOKE
    RIGHT ROLLBACK ROWCOUNT ROWGUIDCOL RULE SAVE SCHEMA SECURITYAUDIT SELECT
    SEMANTICKEYPHRASETABLE SEMANTICSIMILARITYDETAILSTABLE SEMANTICSIMILARITYTABLE
    SESSION_USER SET SETUSER SHUTDOWN SOME STATISTICS SYSTEM_USER TABLE TABLESAMPLE
    TEXTSIZE THEN TO TOP TRAN TRANSACTION TRIGGER TRUNCATE TRY_CONVERT TSEQUAL UNION
    UNIQUE UNPIVOT UPDATE UPDATETEXT USE USER VALUES VARYING VIEW WAITFOR WHEN WHERE
    WHILE WITH WITHIN WRITETEXT
""".split())

# Not reserved, but never a table alias where the guard looks for one.
_NOT_AN_ALIAS = {"APPLY", "WINDOW"}

# Keywords refused anywhere in a batch. All are reserved words, so outside
# [brackets] they can only be the real thing, never a column name.
_TXN = "transaction control (BEGIN TRAN, COMMIT, ROLLBACK, SAVE) is blocked: CGRem manages the transaction itself"
_PERMS = "permission changes (GRANT, REVOKE, DENY) are blocked"
_BACKUP = "BACKUP and RESTORE are blocked"
_FLOW = "isn't on the allowed list (no loops or jumps; IF / ELSE and BEGIN ... END are available)"
_CURSOR = "cursors are blocked (DECLARE CURSOR, OPEN, CLOSE, DEALLOCATE)"
_TEXTPTR = "READTEXT, WRITETEXT and UPDATETEXT are blocked"
_REMOTE = "is blocked: it names its own server or file, so no allowlist applies. Use OPENQUERY or a four-part name"
ALWAYS_BLOCKED = {
    "EXEC": "EXEC is blocked: the guard can't see what a stored procedure or dynamic SQL would run",
    "EXECUTE": "EXECUTE is blocked: the guard can't see what a stored procedure or dynamic SQL would run",
    "MERGE": "MERGE is blocked: use INSERT, UPDATE or DELETE on a #temp table instead",
    "GRANT": _PERMS, "REVOKE": _PERMS, "DENY": _PERMS,
    "BACKUP": _BACKUP, "RESTORE": _BACKUP, "DUMP": _BACKUP, "LOAD": _BACKUP,
    "DBCC": "DBCC is blocked",
    "KILL": "KILL is blocked",
    "SHUTDOWN": "SHUTDOWN is blocked",
    "RECONFIGURE": "RECONFIGURE is blocked",
    "CHECKPOINT": "CHECKPOINT is blocked",
    "WAITFOR": "WAITFOR is blocked: it only holds the connection open",
    "USE": "USE is blocked: name the database in the tool call, or write database.schema.table",
    "TRAN": _TXN, "TRANSACTION": _TXN, "COMMIT": _TXN, "ROLLBACK": _TXN, "SAVE": _TXN,
    # OPENQUERY is not here: _rule_openquery allows it for the linked servers on the allowlist.
    "OPENROWSET": "OPENROWSET " + _REMOTE,
    "OPENDATASOURCE": "OPENDATASOURCE " + _REMOTE,
    "OPENXML": "OPENXML is blocked: it needs sp_xml_preparedocument, which is an EXEC; "
               "use the xml methods .nodes() and .value() instead",
    "BULK": "BULK INSERT is blocked",
    "WHILE": "WHILE " + _FLOW, "GOTO": "GOTO " + _FLOW, "BREAK": "BREAK " + _FLOW,
    "CONTINUE": "CONTINUE " + _FLOW, "RETURN": "RETURN " + _FLOW,
    "RAISERROR": "RAISERROR isn't on the allowed list: use PRINT",
    "CURSOR": _CURSOR, "OPEN": _CURSOR, "CLOSE": _CURSOR, "DEALLOCATE": _CURSOR,
    "TRIGGER": "anything to do with triggers is blocked",
    "SETUSER": "SETUSER is blocked", "REVERT": "REVERT is blocked",
    "READTEXT": _TEXTPTR, "WRITETEXT": _TEXTPTR, "UPDATETEXT": _TEXTPTR,
}

# Table hints that take locks or hold them longer. On PROD they would block the
# application. Not reserved words (bar HOLDLOCK), so a column with one of these
# names has to go in [brackets].
LOCK_HINTS_BLOCKED = {
    "TABLOCK", "TABLOCKX", "UPDLOCK", "XLOCK", "HOLDLOCK", "PAGLOCK", "ROWLOCK",
    "SERIALIZABLE", "REPEATABLEREAD", "READCOMMITTEDLOCK",
}

# OPTION (...) query hints, by first word. Everything on this list only changes
# how the plan is built. Left off on purpose: QUERYTRACEON (trace flags),
# USE HINT / USE PLAN, TABLE HINT (a back door for lock hints) and the memory
# grant hints.
OPTION_HINTS_ALLOWED = {
    "RECOMPILE", "MAXDOP", "OPTIMIZE", "MAXRECURSION", "FAST", "FORCE",
    "HASH", "LOOP", "MERGE", "CONCAT", "ORDER", "KEEP", "KEEPFIXED",
}

# SET options Claude may change. The rest (LOCK_TIMEOUT, DEADLOCK_PRIORITY,
# ROWCOUNT, XACT_ABORT, IDENTITY_INSERT, CONTEXT_INFO ...) belong to the server.
SET_ON_OFF = {
    "NOCOUNT", "ANSI_NULLS", "ANSI_WARNINGS", "ANSI_PADDING", "QUOTED_IDENTIFIER",
    "ARITHABORT", "CONCAT_NULL_YIELDS_NULL",
}
SET_ONE_VALUE = {"DATEFIRST", "DATEFORMAT", "LANGUAGE"}
_SET_ALLOWED_TEXT = (
    "allowed: SET @variable, " + ", ".join(sorted(SET_ON_OFF | SET_ONE_VALUE))
    + ", STATISTICS IO / TIME, TRANSACTION ISOLATION LEVEL READ UNCOMMITTED or SNAPSHOT"
)

# A statement must start with one of these.
_ALLOWED_STARTS_TEXT = (
    "SELECT, WITH, DECLARE, SET, PRINT, IF, BEGIN ... END, and INSERT / UPDATE / DELETE / "
    "CREATE / ALTER / DROP / TRUNCATE on #temp tables"
)

# Keywords that begin a new statement when met outside brackets. T-SQL doesn't
# need semicolons, so this is how "SELECT 1 SELECT 2" is seen as two statements.
# All are reserved words. SELECT, SET and WITH also appear inside a statement
# (UNION ALL SELECT, UPDATE ... SET, WITH (NOLOCK)); _find_end handles those.
_STATEMENT_STARTS = {
    "SELECT", "INSERT", "UPDATE", "DELETE", "DECLARE", "PRINT", "IF", "BEGIN",
    "CREATE", "ALTER", "DROP", "TRUNCATE", "SET", "WITH",
}

# The verbs that write. Each one must be checked by its own handler in the
# statement walk; any that turns up somewhere a handler didn't look is refused.
_WRITE_VERBS = {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "DROP", "CREATE", "ALTER"}

_SET_OPERATORS = {"UNION", "EXCEPT", "INTERSECT"}

# What ends a FROM clause (all reserved, bar WINDOW).
_FROM_CLAUSE_ENDS = {"WHERE", "GROUP", "HAVING", "ORDER", "OPTION", "WINDOW", "FOR"} | _SET_OPERATORS

# First words of the old hint style without WITH: FROM Run (NOLOCK). Used to
# tell that apart from a function call: FROM dbo.SomeFunction(1).
_TABLE_HINT_WORDS = {
    "NOLOCK", "READUNCOMMITTED", "READCOMMITTED", "READPAST", "NOWAIT", "SNAPSHOT",
    "INDEX", "FORCESEEK", "FORCESCAN", "NOEXPAND",
}

# Schemas of catalog views and DMVs: small, and exempt from the scan rule.
_CATALOG_SCHEMAS = {"SYS", "INFORMATION_SCHEMA"}


@dataclass(frozen=True)
class Source:
    """One thing a FROM clause reads."""
    kind: str            # "object", "tablevar", "derived" (a subquery), "function" or "unknown"
    parts: tuple         # the name split on dots: ("dbo", "Run"), ("#t",), ("@ids",)
    alias: str | None

    @property
    def name(self) -> str:
        if self.kind in ("derived", "unknown"):
            return self.parts[0]            # "(subquery)", or the token the guard couldn't read
        return _show_name(self.parts)

    @property
    def exposed(self) -> str | None:
        """The name the rest of the query knows this source by: its alias, or else the table's own name."""
        if self.alias is not None:
            return self.alias
        return self.parts[-1] if self.kind in ("object", "tablevar") else None

    @property
    def is_session_object(self) -> bool:
        """True for the two things only this session can see: #temp and @table."""
        if self.kind == "tablevar":
            return True
        return self.kind == "object" and len(self.parts) == 1 and _is_local_temp(self.parts[0])


def _show_name(parts) -> str:
    """Write a name back out for a reason, with [brackets] where it needs them: [172.31.1.12].db.dbo.Run"""
    shown = []
    for part in parts:
        plain = part != "" and part[0] in _WORD_START and all(c in _WORD_CHARS for c in part)
        shown.append(part if plain or part == "" else f"[{part}]")
    return ".".join(shown)


def _string_value(literal: str) -> str:
    """The text a string token stands for: N'it''s' -> it's"""
    body = literal[2:-1] if literal[0] in "Nn" else literal[1:-1]
    return body.replace("''", "'")


# --- OPENQUERY strings that run on MySQL -------------------------------------
# The guard reads an OPENQUERY string with its T-SQL lexer, but a MySQL link
# runs it as MySQL. Where the two read the same text differently, the guard
# could see a comment or a string where MySQL sees code:
#   /*! INTO OUTFILE '/x' */   MySQL runs what's inside /*! ... */ (and /*+ is a hint)
#   /* /* */ INTO ... # */     MySQL comments don't nest: the first */ ends it
#   1 --1 INTO ...             MySQL's -- is a comment only when a space follows
#   'x\' ' INTO ... -- '       MySQL reads \' as a quote inside the string
#   # ...                      MySQL reads # as a line comment
#   [name]                     T-SQL's quoted name; to MySQL a ' inside it opens a string
# So for a MySQL link these are refused before the lexer runs, and what is left
# reads the same in both: plain words, numbers, punctuation and '...' / "..."
# strings with doubled quotes.

def _check_mysql_text(sql: str) -> None:
    """Refuse anything in `sql` that MySQL would read differently from the guard's T-SQL lexer."""
    def line_at(k: int) -> int:
        return sql.count("\n", 0, k) + 1

    n = len(sql)
    i = 0
    while i < n:
        c = sql[i]
        if c in "'\"":
            # A string ('...' to both; "..." is a string to MySQL and a name to the
            # lexer, which is harmless). A doubled quote is one quote to both.
            j = i + 1
            while j < n:
                if sql[j] == "\\":
                    raise Blocked(f"backslash inside a string on line {line_at(j)}: MySQL reads it as an escape "
                                  "and T-SQL doesn't, so the guard can't be sure where the string ends. Leave it "
                                  "out (for a LIKE pattern, ESCAPE with another character)")
                if sql[j] == c:
                    if sql.startswith(c, j + 1):
                        j += 2
                        continue
                    break
                j += 1
            i = j + 1           # past the closing quote; an unclosed one is the lexer's to report
            continue
        if c == "\\":
            raise Blocked(f"backslash on line {line_at(i)}: MySQL and T-SQL read it differently, leave it out")
        if c == "#":
            raise Blocked(f"# on line {line_at(i)}: MySQL reads # as the start of a comment, leave it out")
        if c == "`":
            raise Blocked(f"backtick-quoted name on line {line_at(i)}: the guard can't read MySQL's backtick "
                          "quoting, so leave names bare")
        if c in "[]":
            raise Blocked(f"[bracketed] name on line {line_at(i)}: MySQL has no [names], leave names bare")
        if sql.startswith("--", i) or sql.startswith("/*", i):
            raise Blocked(f"comment on line {line_at(i)}: MySQL reads comments differently from T-SQL "
                          "(/*! ... */ runs, -- needs a space after it, /* doesn't nest), so a query to a "
                          "MySQL link can't have comments")
        i += 1


def _check_mysql_tokens(tokens: list[Token]) -> None:
    """Refuse MySQL reads that pass the one-SELECT shape but are not plain reads."""
    for k, t in enumerate(tokens):
        if t.kind != WORD:
            continue
        before = tokens[k - 1] if k > 0 else _END
        if t.upper == "SHARE" and before.upper in ("FOR", "IN"):
            raise Blocked(f"FOR SHARE / LOCK IN SHARE MODE on line {t.line}: a locking read holds up writes "
                          "to the rows it reads. Leave it out; a plain SELECT doesn't lock")
        if t.upper == "LOAD_FILE":
            raise Blocked(f"LOAD_FILE on line {t.line} reads a file on the MySQL server, not a table")


def _is_local_temp(name: str) -> bool:
    """#x is this session's own temp table. ##x is global: other sessions can see it."""
    return len(name) > 1 and name.startswith("#") and not name.startswith("##")


class _Checker:
    def __init__(self, tokens: list[Token], policy: Policy, scan_local: bool, inside_openquery: bool = False):
        self.toks = tokens
        self.n = len(tokens)
        self.policy = policy
        self.scan_local = scan_local              # True when the SQL runs on live PROD itself
        self.inside_openquery = inside_openquery  # True while checking the string of an OPENQUERY
        self.linked: list[str] = []               # linked servers read through, for the Verdict
        self.match: dict[int, int] = {}       # index of each "(" -> index of its ")"
        self.close_of: list[int] = []         # per token: index of the ")" closing the bracket it sits in
        self.kinds: list[str] = []            # statement kinds, for the Verdict
        self.checked_writes: set[int] = set() # write verbs a handler has checked
        # (start, end, cte_names): every stretch of tokens that can hold a SELECT.
        # The scan rule needs to know where each statement ends and which names are CTEs.
        self.regions: list[tuple[int, int, tuple]] = []
        # (verb index, FROM index, end, cte_names) for each UPDATE / DELETE with a
        # FROM clause of its own. The scan rule looks at what those read too.
        self.dml_froms: list[tuple[int, int, int, tuple]] = []

    def run(self) -> None:
        """The four steps, in order. Raises Blocked at the first thing that isn't allowed."""
        self.match_brackets()
        self.batch_rules()
        self.walk_statements()
        self.scan_rule()

    # ---- small helpers ----------------------------------------------------

    def _tok(self, i: int) -> Token:
        return self.toks[i] if 0 <= i < self.n else _END

    def _is_punct(self, i: int, char: str) -> bool:
        t = self._tok(i)
        return t.kind == PUNCT and t.text == char

    def _is_name(self, t: Token) -> bool:
        """Could this token be (part of) an object name? [anything], or a word that isn't reserved."""
        return t.kind == QUOTED or (t.kind == WORD and t.upper not in RESERVED)

    def _is_alias_word(self, t: Token) -> bool:
        return self._is_name(t) and t.upper not in _NOT_AN_ALIAS

    def _top_level(self, start: int, end: int):
        """The token indexes in [start, end), stepping over anything inside brackets.

        Yields the "(" itself, then carries on after its ")". This is how the guard
        looks at one query's own clauses without wandering into its subqueries.
        """
        i = start
        while i < end:
            yield i
            i = self.match[i] + 1 if self._is_punct(i, "(") else i + 1

    def _read_name(self, i: int) -> tuple[list[Token | None], int]:
        """Read an object name at token i: Run, dbo.Run, [db].dbo.Run, db..Run.

        Returns (parts, index after the name). An omitted part (db..Run) is None.
        Returns ([], i) when there is no name there.
        """
        if not self._is_name(self._tok(i)):
            return [], i
        parts: list[Token | None] = [self._tok(i)]
        i += 1
        while self._is_punct(i, "."):
            i += 1
            if self._is_name(self._tok(i)):
                parts.append(self._tok(i))
                i += 1
            else:
                parts.append(None)
        return parts, i

    @staticmethod
    def _show(parts: list[Token | None]) -> str:
        return _show_name([p.text if p else "" for p in parts])

    def _write_target_problem(self, parts: list[Token | None], table_var_ok: bool) -> str | None:
        """None when `parts` names a #temp table (or @table variable); otherwise why it doesn't."""
        if not parts:
            return "the guard can't read the target's name"
        last = parts[-1]
        if last is not None and last.text.startswith("##"):
            return "a ## global temp table is visible to other sessions, use a single # table"
        if len(parts) > 1:
            if last is not None and last.text.startswith("#"):
                return f"write the temp table as plain {last.text}, with no database or schema in front"
            return "only #temp tables and @table variables can be written"
        if _is_local_temp(last.text):
            return None
        # [@t] in brackets is an ordinary table that happens to be called "@t".
        if table_var_ok and last.kind == WORD and last.text.startswith("@") and not last.text.startswith("@@"):
            return None
        if table_var_ok:
            return "only #temp tables and @table variables can be written"
        return "only #temp tables are allowed here"

    # =========================================================================
    # Brackets
    # =========================================================================

    def match_brackets(self) -> None:
        """Pair up ( and ). Subqueries live in brackets, so most rules lean on this."""
        open_stack: list[int] = []
        for i, t in enumerate(self.toks):
            if self._is_punct(i, "("):
                open_stack.append(i)
            elif self._is_punct(i, ")"):
                if not open_stack:
                    raise Blocked(f"the ) on line {t.line} has no matching (")
                self.match[open_stack.pop()] = i
        if open_stack:
            raise Blocked(f"the ( on line {self.toks[open_stack[-1]].line} is never closed")

        # For each token, where does the bracket it sits in end? (n = not in one)
        self.close_of = [self.n] * self.n
        open_stack = []
        for i in range(self.n):
            if self._is_punct(i, ")"):
                open_stack.pop()
            self.close_of[i] = self.match[open_stack[-1]] if open_stack else self.n
            if self._is_punct(i, "("):
                open_stack.append(i)

    # =========================================================================
    # 2. BATCH RULES: refused wherever they appear
    # =========================================================================
    # These look at each token and its neighbours only. They don't depend on
    # where statements begin and end, so they hold even if step 3 misreads one.

    def batch_rules(self) -> None:
        for i, t in enumerate(self.toks):
            if t.kind == WORD:
                self._rule_go(i, t)
                self._rule_blocked_keyword(i, t)
                self._rule_lock_hint(i, t)
                self._rule_option_hints(i, t)
                self._rule_into(i, t)
                self._rule_fetch(i, t)
                self._rule_sequence(i, t)
                self._rule_openquery(i, t)
            self._rule_four_part_name(i, t)

    def _rule_go(self, i: int, t: Token) -> None:
        # GO is not T-SQL. SSMS cuts the script there and sends each piece on its
        # own; sent as-is, the server would read GO as a column alias or a
        # procedure name. So: a line with only GO on it (or GO 5) is refused.
        if t.upper != "GO":
            return
        before = self._tok(i - 1)
        after = self._tok(i + 1)
        if after.kind == NUMBER and after.line == t.line:
            after = self._tok(i + 2)
        alone_on_line = (before.kind == END or before.end_line < t.line) and (after.kind == END or after.line > t.line)
        if alone_on_line:
            raise Blocked(f"GO on line {t.line}: GO is an SSMS batch separator, not SQL. Send one batch at a time")

    def _rule_blocked_keyword(self, i: int, t: Token) -> None:
        if t.upper not in ALWAYS_BLOCKED:
            return
        # Two places where a blocked word is harmless:
        #   SET TRANSACTION ISOLATION LEVEL ...  (the SET handler checks the level)
        #   MERGE JOIN / MERGE UNION             (join hints, not the MERGE statement)
        if t.upper == "TRANSACTION" and self._tok(i - 1).upper == "SET":
            return
        if t.upper == "MERGE" and self._tok(i + 1).upper in ("JOIN", "UNION"):
            return
        raise Blocked(f"{ALWAYS_BLOCKED[t.upper]} (line {t.line})")

    def _rule_lock_hint(self, i: int, t: Token) -> None:
        if [self._tok(i - k).upper for k in (3, 2, 1)] == ["TRANSACTION", "ISOLATION", "LEVEL"]:
            return      # SET TRANSACTION ISOLATION LEVEL SERIALIZABLE: the SET handler refuses it
        if t.upper in LOCK_HINTS_BLOCKED:
            raise Blocked(
                f"{t.upper} on line {t.line}: table hints that take or hold locks are not allowed "
                "(NOLOCK, READUNCOMMITTED, INDEX, FORCESEEK and NOEXPAND are fine). "
                f"If {t.text} is a column name, put it in [brackets]"
            )

    def _rule_option_hints(self, i: int, t: Token) -> None:
        # OPTION (hint, hint, ...): the first word of each hint must be on the list.
        if t.upper != "OPTION":
            return
        if not self._is_punct(i + 1, "("):
            raise Blocked(f"OPTION on line {t.line} must be followed by (hints)")
        allowed = ", ".join(sorted(OPTION_HINTS_ALLOWED))
        at_hint_start = True
        for j in self._top_level(i + 2, self.match[i + 1]):
            hint = self.toks[j]
            if at_hint_start:
                if hint.upper not in OPTION_HINTS_ALLOWED:
                    raise Blocked(f"OPTION hint {hint.text} on line {hint.line} isn't on the allowed list ({allowed})")
                if hint.upper == "MAXDOP":
                    cores = self._tok(j + 1)
                    if cores.kind != NUMBER or not cores.text.isdigit() or not 1 <= int(cores.text) <= MAXDOP_LIMIT:
                        raise Blocked(f"OPTION (MAXDOP n) must be between 1 and {MAXDOP_LIMIT}; 0 would mean every core")
                at_hint_start = False
            if self._is_punct(j, ","):
                at_hint_start = True

    def _rule_into(self, i: int, t: Token) -> None:
        # INTO names where rows get written: INSERT INTO x, SELECT ... INTO x,
        # OUTPUT ... INTO x. Whatever the statement, x must be #temp or @table.
        if t.upper != "INTO":
            return
        parts, _ = self._read_name(i + 1)
        problem = self._write_target_problem(parts, table_var_ok=True)
        if problem:
            where = "INSERT into" if self._tok(i - 1).upper == "INSERT" else "INTO"
            raise Blocked(f"{where} {self._show(parts) or '?'}, {problem} (line {t.line})")

    def _rule_fetch(self, i: int, t: Token) -> None:
        # FETCH is fine in ORDER BY ... OFFSET n ROWS FETCH NEXT n ROWS ONLY.
        # The other FETCH reads from a cursor, and cursors are blocked.
        if t.upper == "FETCH" and self._tok(i - 1).upper not in ("ROW", "ROWS"):
            raise Blocked(f"FETCH on line {t.line} is only allowed in OFFSET ... ROWS FETCH NEXT ... ROWS ONLY; {_CURSOR}")

    def _rule_sequence(self, i: int, t: Token) -> None:
        # NEXT VALUE FOR looks like a read but it moves a sequence on: a write.
        if t.upper == "NEXT" and self._tok(i + 1).upper == "VALUE" and self._tok(i + 2).upper == "FOR":
            raise Blocked(f"NEXT VALUE FOR on line {t.line} changes a sequence, so it is a write")

    # ---- linked servers ----------------------------------------------------
    # A linked server is a door from this server to another one. The far server
    # doesn't see the read-only login: it sees whatever account the link is
    # mapped to, and that account may be able to write. So the guard lets a
    # query through a link only when (a) the link is on this server's allowlist
    # and (b) everything it does on the far side is a read.

    def _allowed_link(self, name: Token, what: str, hint: str = "") -> str:
        """Return the allowlist's spelling of linked server `name`, or block. `hint` is added to a "not on the list" reason."""
        shown = _show_name([name.text])
        if self.policy.is_never_link(name.text):
            raise Blocked(f"{what}: linked server {shown} is on the never list in config.toml and must not be reached")
        allowed = self.policy.allowed_link(name.text)
        if allowed is not None:
            return allowed
        if self.inside_openquery:
            raise Blocked(f"{what}: a query inside OPENQUERY can't go on to another linked server")
        may_use = ", ".join(_show_name([x]) for x in self.policy.linked_servers) or "none"
        raise Blocked(f"{what}: {shown} is not a linked server that '{self.policy.server_key}' may read through "
                      f"(allowed: {may_use}){hint}")

    def _touch(self, server: str) -> None:
        if server not in self.linked:
            self.linked.append(server)

    def _rule_four_part_name(self, i: int, t: Token) -> None:
        # server.database.schema.table reads through a linked server. Count the
        # dots in a.b.c.d (parts may be left out: server.db..table still has three).
        if t.kind not in (WORD, QUOTED) or self._is_punct(i - 1, "."):
            return      # not a name, or not the first part of one
        dots = 0
        j = i + 1
        while self._is_punct(j, "."):
            dots += 1
            j += 1
            if self._tok(j).kind in (WORD, QUOTED):
                j += 1
        if dots < 3:
            return
        shown = "".join("." if x.kind == PUNCT else _show_name([x.text]) for x in self.toks[i:j])
        alias_hint = "If it is database.schema.table.column, give the table an alias and write alias.column"
        if dots > 3:
            raise Blocked(f"{shown} on line {t.line} has too many parts to be a table name. {alias_hint}")
        server = self._allowed_link(
            t, f"{shown} on line {t.line} has four parts, so it reads through a linked server", f". {alias_hint}")
        if self._is_punct(j, "("):
            # A function on the far server, or an old-style hint. SQL Server refuses
            # both on a four-part name; OPENQUERY is the way to run them over there.
            raise Blocked(f"{shown} on line {t.line} is followed by a bracket: functions and table hints "
                          "can't be used on a four-part name, use OPENQUERY instead")
        self._touch(server)
        # Reading is all a four-part name can do here: every write handler in
        # step 3 wants a plain #temp or @table target, so a write to one is refused there.

    def _rule_openquery(self, i: int, t: Token) -> None:
        # OPENQUERY(server, N'query') sends the string to the far server and runs
        # it there. The guard reads the string as the SQL it is, with these rules:
        #   - the server must be on the allowlist
        #   - the string must be a literal, so the guard can see it
        #   - it must be one SELECT, optionally after SET options (the ETL's
        #     pattern: SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED; SELECT ...)
        #   - if the far server is live PROD, the PROD scan rule applies inside
        #   - if the far server is MySQL, nothing MySQL reads differently from T-SQL
        if t.upper != "OPENQUERY":
            return
        name, text = self._tok(i + 2), self._tok(i + 4)
        well_formed = (self._is_punct(i + 1, "(") and name.kind in (WORD, QUOTED) and self._is_punct(i + 3, ",")
                       and text.kind == STRING and self.match.get(i + 1) == i + 5)
        if not well_formed:
            raise Blocked(f"OPENQUERY on line {t.line} must be written OPENQUERY(linked_server, N'SELECT ...'), "
                          "with the query as a plain string so the guard can read it")
        server = self._allowed_link(name, f"OPENQUERY on line {t.line}")
        self._touch(server)

        where = f"inside the OPENQUERY to {_show_name([server])} on line {t.line} (line numbers count within its string)"
        mysql = self.policy.is_mysql_link(server)
        try:
            value = _string_value(text.text)
            if mysql:
                _check_mysql_text(value)        # before the lexer: what MySQL reads differently
            inner_tokens = tokenize(value)
            if not inner_tokens:
                raise Blocked("the query string is empty")
            if mysql:
                _check_mysql_tokens(inner_tokens)
            inner = _Checker(inner_tokens, Policy(server_key=server),
                             scan_local=self.policy.is_prod_link(server), inside_openquery=True)
            inner.run()
        except Blocked as stop:
            raise Blocked(f"{where}: {stop}") from None

        # Shape: SET ... ; SET ... ; [WITH ...] SELECT. Nothing else, and no #temp tables over there.
        shape = list(inner.kinds)
        while shape[:1] == ["SET"]:
            shape.pop(0)
        if shape[:1] == ["WITH"]:
            shape.pop(0)
        if shape != ["SELECT"]:
            raise Blocked(f"{where}: the string must be one SELECT, optionally after SET options such as "
                          f"SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED (found: {', '.join(inner.kinds)})")

    # =========================================================================
    # 3. STATEMENT WALK
    # =========================================================================

    def walk_statements(self) -> None:
        i = 0
        while i < self.n:
            i = self._statement(i)
        # Every write verb must have been checked by its own handler. One left
        # over sits somewhere the guard doesn't understand: inside brackets, for
        # example SELECT ... FROM (DELETE dbo.Run OUTPUT deleted.*) x.
        for j, t in enumerate(self.toks):
            if t.upper in _WRITE_VERBS and j not in self.checked_writes:
                raise Blocked(f"{t.upper} on line {t.line} is in a place the guard can't check; "
                              "writes must be statements of their own")

    def _statement(self, i: int, ctes: tuple = (), region_start: int | None = None) -> int:
        """Check the statement that starts at token i; return the index after it."""
        t = self._tok(i)
        if self._is_punct(i, ";"):
            return i + 1                       # an empty statement
        handler = {
            "SELECT": self._select, "WITH": self._with, "INSERT": self._insert,
            "UPDATE": self._update, "DELETE": self._delete, "DECLARE": self._declare,
            "SET": self._set, "PRINT": self._print, "IF": self._if, "BEGIN": self._begin,
            "CREATE": self._create, "ALTER": self._alter, "DROP": self._drop,
            "TRUNCATE": self._truncate,
        }.get(t.upper)
        if handler is None:
            self._refuse_start(t)
        if handler in (self._select, self._insert, self._update, self._delete):
            end = handler(i, ctes, i if region_start is None else region_start)
        else:
            end = handler(i)
        return end + 1 if self._is_punct(end, ";") else end

    def _refuse_start(self, t: Token):
        if t.upper == "END":
            raise Blocked(f"END on line {t.line} has no matching BEGIN")
        if t.upper == "ELSE":
            raise Blocked(f"ELSE on line {t.line} has no matching IF")
        if t.kind == WORD and t.upper.startswith(("SP_", "XP_")):
            raise Blocked(f"{t.text} on line {t.line} would run a stored procedure: "
                          "a bare procedure name at the start of a batch is an EXEC")
        if t.kind == END:
            raise Blocked("the batch ends where a statement was expected (after IF ... or ELSE)")
        note = " (A bare procedure name counts as an EXEC)" if t.kind in (WORD, QUOTED) else ""
        raise Blocked(
            f"can't tell what statement starts at {t.text!r} on line {t.line}. Each statement must start with "
            f"one of: {_ALLOWED_STARTS_TEXT}.{note}"
        )

    def _find_end(self, scan_from: int, first_select_continues: bool = False) -> int:
        """Find where the current statement stops; return the index of the token after it.

        It stops at a top-level ";", at the END or ELSE of the block it sits in,
        or at a keyword that begins another statement. Brackets are skipped
        whole, so nothing inside a subquery can end the statement.

        first_select_continues: for INSERT #t SELECT ..., where the first SELECT
        belongs to the INSERT.
        """
        case_depth = 0      # CASE ... END: that END (and ELSE) belongs to the expression
        i = scan_from
        while i < self.n:
            if self._is_punct(i, "("):
                i = self.match[i] + 1
                continue
            if self._is_punct(i, ";"):
                return i
            word = self.toks[i].upper
            if word == "CASE":
                case_depth += 1
            elif word == "END":
                if case_depth == 0:
                    return i
                case_depth -= 1
            elif word == "ELSE":
                if case_depth == 0:
                    return i
            elif word == "VALUES":
                first_select_continues = False      # INSERT #t VALUES (...) has no SELECT of its own
            elif word == "SELECT":
                # ... UNION ALL SELECT ... is still the same statement.
                if self._tok(i - 1).upper in _SET_OPERATORS or (
                        self._tok(i - 1).upper == "ALL" and self._tok(i - 2).upper == "UNION"):
                    pass
                elif first_select_continues:
                    first_select_continues = False
                else:
                    return i
            elif word == "WITH":
                # WITH (NOLOCK), TOP 5 WITH TIES, GROUP BY x WITH ROLLUP carry on;
                # WITH name AS (...) starts a new statement.
                if not (self._is_punct(i + 1, "(") or self._tok(i + 1).upper in ("TIES", "ROLLUP", "CUBE")):
                    return i
            elif word in _STATEMENT_STARTS:
                return i
            i += 1
        return self.n

    # ---- reads ------------------------------------------------------------

    def _select(self, i: int, ctes: tuple, region_start: int) -> int:
        end = self._find_end(i + 1)
        # SELECT ... INTO #t builds a temp table. _rule_into has already refused real
        # tables; a table variable can't be built this way either, so say so here.
        has_into = False
        for j in self._top_level(i + 1, end):
            if self.toks[j].upper == "INTO":
                has_into = True
                parts, _ = self._read_name(j + 1)
                problem = self._write_target_problem(parts, table_var_ok=False)
                if problem:
                    raise Blocked(f"SELECT ... INTO {self._show(parts)}, {problem} "
                                  f"(to fill a table variable use INSERT INTO ... SELECT) (line {self.toks[j].line})")
        self.kinds.append("SELECT INTO" if has_into else "SELECT")
        self.regions.append((region_start, end, ctes))
        return end

    def _with(self, i: int) -> int:
        """WITH a AS (...), b AS (...) followed by SELECT / INSERT / UPDATE / DELETE."""
        names = []
        j = i + 1
        while True:
            name = self._tok(j)
            if not self._is_name(name):
                raise Blocked(f"can't read the WITH on line {self._tok(i).line}: expected WITH name AS ( ... )")
            # A CTE called #t would stand in for the temp table of that name, and
            # writing "to #t" would then write through the CTE to a real table.
            if name.text.startswith(("#", "@")):
                raise Blocked(f"a CTE can't be named {name.text}: names starting with # or @ are kept for temp objects")
            names.append(name.text.upper())
            j += 1
            if self._is_punct(j, "("):                 # optional column list: WITH a (x, y) AS
                j = self.match[j] + 1
            if self._tok(j).upper != "AS" or not self._is_punct(j + 1, "("):
                raise Blocked(f"can't read the WITH on line {self._tok(i).line}: expected AS ( ... ) after {name.text}")
            j = self.match[j + 1] + 1
            if self._is_punct(j, ","):
                j += 1
                continue
            break
        if self._tok(j).upper not in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            raise Blocked(f"the WITH on line {self._tok(i).line} must be followed by SELECT, INSERT, UPDATE or DELETE")
        self.kinds.append("WITH")
        # Hand over to the main statement. It runs from the WITH (so the scan
        # rule sees the CTE bodies) and knows the CTE names.
        return self._statement(j, ctes=tuple(names), region_start=i)

    def _declare(self, i: int) -> int:
        var = self._tok(i + 1)
        if not (var.kind == WORD and var.text.startswith("@") and not var.text.startswith("@@")):
            raise Blocked(f"DECLARE on line {var.line or self._tok(i).line} must declare an @variable")
        end = self._find_end(i + 2)
        self.kinds.append("DECLARE")
        self.regions.append((i, end, ()))
        return end

    def _print(self, i: int) -> int:
        end = self._find_end(i + 1)
        self.kinds.append("PRINT")
        self.regions.append((i, end, ()))
        return end

    def _set(self, i: int) -> int:
        """SET @variable = ..., or one of the allowed session options."""
        first = self._tok(i + 1)
        j = i + 1

        # SET @variable = expression
        if first.kind == WORD and first.text.startswith("@") and not first.text.startswith("@@"):
            end = self._find_end(i + 2)
            self.kinds.append("SET")
            self.regions.append((i, end, ()))
            return end

        self.kinds.append("SET")

        # SET NOCOUNT ON, SET ANSI_NULLS, ANSI_WARNINGS OFF
        if first.upper in SET_ON_OFF:
            while self._tok(j).upper in SET_ON_OFF and self._is_punct(j + 1, ","):
                j += 2
            if self._tok(j).upper in SET_ON_OFF and self._tok(j + 1).upper in ("ON", "OFF"):
                return j + 2
            if self._tok(j).upper in SET_ON_OFF:
                raise Blocked(f"SET {self._tok(j).text} on line {first.line} must end with ON or OFF")
            first = self._tok(j)        # the option in the list that isn't allowed: name it below

        # SET STATISTICS IO ON, SET STATISTICS IO, TIME ON
        elif first.upper == "STATISTICS":
            j += 1
            while self._tok(j).upper in ("IO", "TIME") and self._is_punct(j + 1, ","):
                j += 2
            if self._tok(j).upper in ("IO", "TIME") and self._tok(j + 1).upper in ("ON", "OFF"):
                return j + 2

        # SET DATEFIRST 1, SET DATEFORMAT dmy, SET LANGUAGE British: one value
        elif first.upper in SET_ONE_VALUE:
            value = self._tok(j + 1)
            if value.kind in (NUMBER, STRING) or self._is_name(value):
                return j + 2

        # SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED | SNAPSHOT.
        # Both read without taking shared locks. The other levels hold locks.
        elif first.upper == "TRANSACTION":
            words = [self._tok(j + k).upper for k in range(1, 5)]
            if words[:3] == ["ISOLATION", "LEVEL", "SNAPSHOT"]:
                return j + 4
            if words == ["ISOLATION", "LEVEL", "READ", "UNCOMMITTED"]:
                return j + 5
            raise Blocked("SET TRANSACTION ISOLATION LEVEL may only be READ UNCOMMITTED or SNAPSHOT "
                          f"(line {first.line}): the other levels hold locks")

        raise Blocked(f"SET {first.text} on line {self._tok(i).line} isn't allowed here; CGRem sets the "
                      f"session options itself ({_SET_ALLOWED_TEXT})")

    # ---- control flow -------------------------------------------------------

    def _if(self, i: int) -> int:
        """IF condition statement [ELSE statement]."""
        # The condition runs up to the first keyword that starts a statement.
        # Subqueries in it sit in brackets, which _top_level steps over.
        cond_end = None
        case_depth = 0
        for j in self._top_level(i + 1, self.n):
            word = self.toks[j].upper
            if word == "CASE":
                case_depth += 1
            elif word in ("END", "ELSE") and case_depth > 0:
                if word == "END":               # the END (or ELSE) of a CASE expression
                    case_depth -= 1
            elif word in _STATEMENT_STARTS or self._is_punct(j, ";") or word in ("END", "ELSE"):
                cond_end = j
                break
        if cond_end is None or cond_end == i + 1 or self.toks[cond_end].upper not in _STATEMENT_STARTS:
            raise Blocked(f"the IF on line {self._tok(i).line} needs a condition and then an allowed statement "
                          f"({_ALLOWED_STARTS_TEXT})")
        self.kinds.append("IF")
        self.regions.append((i + 1, cond_end, ()))
        after = self._statement(cond_end)
        if self._tok(after).upper == "ELSE":
            after = self._statement(after + 1)
        return after

    def _begin(self, i: int) -> int:
        """BEGIN statement; statement; ... END. Just a group; BEGIN TRAN is something else."""
        nxt = self._tok(i + 1)
        if nxt.upper in ("TRY", "CATCH"):
            raise Blocked(f"BEGIN {nxt.upper} on line {nxt.line}: TRY / CATCH isn't on the allowed list")
        if nxt.upper in ("DISTRIBUTED", "ATOMIC", "DIALOG", "CONVERSATION"):
            raise Blocked(f"BEGIN {nxt.upper} on line {nxt.line} is blocked")
        self.kinds.append("BEGIN")
        j = i + 1
        while self._tok(j).upper != "END":
            if j >= self.n:
                raise Blocked(f"the BEGIN on line {self._tok(i).line} has no END")
            j = self._statement(j)
        return j + 1

    # ---- writes: allowed on #temp tables and @table variables only ---------------

    def _skip_top(self, j: int, verb: str) -> int:
        """Step over TOP (n) [PERCENT] in INSERT / UPDATE / DELETE."""
        if self._tok(j).upper != "TOP":
            return j
        if not self._is_punct(j + 1, "("):
            raise Blocked(f"{verb} TOP needs brackets: TOP (n)")
        j = self.match[j + 1] + 1
        return j + 1 if self._tok(j).upper == "PERCENT" else j

    def _skip_with_hints(self, j: int) -> int:
        """Step over WITH (...) after a table name."""
        if self._tok(j).upper == "WITH" and self._is_punct(j + 1, "("):
            return self.match[j + 1] + 1
        return j

    def _insert(self, i: int, ctes: tuple, region_start: int) -> int:
        """INSERT [INTO] #t / @t ... VALUES or SELECT."""
        self.checked_writes.add(i)
        j = self._skip_top(i + 1, "INSERT")
        if self._tok(j).upper == "INTO":
            j += 1
        parts, j = self._read_name(j)
        problem = self._write_target_problem(parts, table_var_ok=True)
        if problem:
            raise Blocked(f"INSERT into {self._show(parts) or '?'}, {problem} (line {self._tok(i).line})")
        # INSERT #t EXEC ... never gets here: EXEC is refused in the batch rules.
        end = self._find_end(j, first_select_continues=True)
        self.kinds.append("INSERT")
        self.regions.append((region_start, end, ctes))
        return end

    def _update(self, i: int, ctes: tuple, region_start: int) -> int:
        """UPDATE #t SET ...   or   UPDATE t SET ... FROM #t t JOIN ..."""
        self.checked_writes.add(i)
        line = self._tok(i).line
        if self._tok(i + 1).upper == "STATISTICS":
            raise Blocked(f"UPDATE STATISTICS is blocked (line {line})")
        j = self._skip_top(i + 1, "UPDATE")
        target_at = j
        parts, j = self._read_name(j)
        j = self._skip_with_hints(j)
        if not parts or self._tok(j).upper != "SET":
            raise Blocked(f"can't read the UPDATE on line {line}: expected UPDATE target SET ...")
        end = self._find_end(j + 1)
        self._prove_target("UPDATE", parts, target_at, j + 1, end)
        self._note_dml_from(i, j + 1, end, ctes)
        self.kinds.append("UPDATE")
        self.regions.append((region_start, end, ctes))
        return end

    def _delete(self, i: int, ctes: tuple, region_start: int) -> int:
        """DELETE [FROM] #t ...   or   DELETE t FROM #t t JOIN ..."""
        self.checked_writes.add(i)
        j = self._skip_top(i + 1, "DELETE")
        if self._tok(j).upper == "FROM":
            j += 1
        target_at = j
        parts, j = self._read_name(j)
        if not parts:
            raise Blocked(f"can't read the DELETE on line {self._tok(i).line}: expected DELETE [FROM] target ...")
        j = self._skip_with_hints(j)
        end = self._find_end(j)
        self._prove_target("DELETE", parts, target_at, j, end)
        self._note_dml_from(i, j, end, ctes)
        self.kinds.append("DELETE")
        self.regions.append((region_start, end, ctes))
        return end

    def _note_dml_from(self, verb_at: int, body_start: int, end: int, ctes: tuple) -> None:
        """Remember an UPDATE / DELETE's own FROM clause for the scan rule."""
        from_at = self._own_from(body_start, end)
        if from_at is not None:
            self.dml_froms.append((verb_at, from_at, end, ctes))

    def _prove_target(self, verb: str, parts: list[Token | None], target_at: int, body_start: int, end: int) -> None:
        """Prove that an UPDATE or DELETE writes to a #temp table or an @table variable.

        The name after UPDATE / DELETE can be the table itself (UPDATE #t SET ...)
        or an alias from the statement's FROM clause (UPDATE t SET ... FROM #t t).
        SQL Server looks for an alias first, so the guard does the same. If it
        can't prove the target is a # or @ object, it blocks.
        """
        shown = self._show(parts)
        line = self.toks[target_at].line
        if len(parts) != 1:
            raise Blocked(f"{verb} {shown}, {self._write_target_problem(parts, table_var_ok=True)} (line {line})")
        target = parts[0]

        # The statement's own FROM clause: the first FROM outside brackets.
        sources: list[Source] = []
        from_at = self._own_from(body_start, end)
        if from_at is not None:
            sources = self._table_sources(from_at + 1, self._from_clause_end(from_at, end))

        # 1. Is the target a name from that FROM clause? An alias if the source has
        #    one (FROM #t t), else the table's own name (FROM dbo.Run).
        same_name = [s for s in sources if s.exposed is not None and s.exposed.upper() == target.text.upper()]
        if same_name:
            for s in same_name:
                # On a case-sensitive database t and T are different names, so only an exact match counts.
                if s.exposed != target.text:
                    raise Blocked(f"{verb} {shown}: the name is written {s.exposed} in the FROM clause; "
                                  f"use the same letter case in both places (line {line})")
                if not s.is_session_object:
                    what = f"is an alias for {s.name}" if s.alias is not None else f"is {s.name} in the FROM clause"
                    raise Blocked(f"{verb} {shown}: {shown} {what}, "
                                  f"only #temp tables and @table variables can be written (line {line})")
            return

        # 2. Not in the FROM clause, so the target is the object of that name.
        problem = self._write_target_problem(parts, table_var_ok=True)
        if problem:
            hint = "" if from_at is None else f" (if {shown} is an alias, the guard couldn't find it in the FROM clause)"
            raise Blocked(f"{verb} {shown}, {problem}{hint} (line {line})")

        # 3. Belt and braces. UPDATE #t ... FROM dbo.Run #t would update dbo.Run,
        #    because there #t is an alias. Step 1 catches that in the shapes it
        #    knows; this catches the name used as an alias in any shape.
        for j in range(body_start, end):
            t = self.toks[j]
            if t.kind in (WORD, QUOTED) and t.text.upper() == target.text.upper():
                prev = self._tok(j - 1)
                if prev.upper == "AS" or self._is_punct(j - 1, ")") or self._is_alias_word(prev):
                    raise Blocked(f"{verb} {shown}: on line {t.line} the name {shown} is used as an alias "
                                  "for something else, so the guard can't tell what would be written")

    def _truncate(self, i: int) -> int:
        """TRUNCATE TABLE #t"""
        self.checked_writes.add(i)
        parts, j = self._read_name(i + 2) if self._tok(i + 1).upper == "TABLE" else ([], i + 1)
        problem = self._write_target_problem(parts, table_var_ok=False)
        if problem:
            raise Blocked(f"TRUNCATE TABLE {self._show(parts) or '?'}, {problem} (line {self._tok(i).line})")
        self.kinds.append("TRUNCATE TABLE")
        return j

    def _drop(self, i: int) -> int:
        """DROP TABLE [IF EXISTS] #a, #b"""
        self.checked_writes.add(i)
        line = self._tok(i).line
        what = self._tok(i + 1)
        if what.upper != "TABLE":
            raise Blocked(f"DROP {what.text} on line {line}: only DROP TABLE #temp is allowed")
        j = i + 2
        if self._tok(j).upper == "IF" and self._tok(j + 1).upper == "EXISTS":
            j += 2
        while True:
            parts, j = self._read_name(j)
            problem = self._write_target_problem(parts, table_var_ok=False)
            if problem:
                raise Blocked(f"DROP TABLE {self._show(parts) or '?'}, {problem} (line {line})")
            if not self._is_punct(j, ","):
                break
            j += 1
        self.kinds.append("DROP TABLE")
        return j

    def _create(self, i: int) -> int:
        """CREATE TABLE #t (...)   or   CREATE [UNIQUE] [CLUSTERED | NONCLUSTERED] INDEX ix ON #t (...)"""
        self.checked_writes.add(i)
        line = self._tok(i).line
        what = self._tok(i + 1)

        if what.upper == "TABLE":
            parts, j = self._read_name(i + 2)
            problem = self._write_target_problem(parts, table_var_ok=False)
            if problem:
                raise Blocked(f"CREATE TABLE {self._show(parts) or '?'}, {problem} (line {line})")
            kind = "CREATE TABLE"

        elif what.upper in ("UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "INDEX"):
            j = i + 1
            while self._tok(j).upper in ("UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE"):
                j += 1
            if self._tok(j).upper != "INDEX" or not self._is_name(self._tok(j + 1)) or self._tok(j + 2).upper != "ON":
                raise Blocked(f"can't read the CREATE INDEX on line {line}: expected CREATE INDEX name ON #temp (...)")
            parts, j = self._read_name(j + 3)
            problem = self._write_target_problem(parts, table_var_ok=False)
            if problem:
                raise Blocked(f"CREATE INDEX on {self._show(parts) or '?'}, {problem} (line {line})")
            kind = "CREATE INDEX"

        else:
            raise Blocked(f"CREATE {what.text} on line {line}: only CREATE TABLE #temp and "
                          "CREATE INDEX ... ON #temp are allowed")

        end = self._find_end(j)
        self.kinds.append(kind)
        self.regions.append((i, end, ()))
        return end

    def _alter(self, i: int) -> int:
        """ALTER TABLE #t ADD ... (a column, a constraint or an index)"""
        self.checked_writes.add(i)
        line = self._tok(i).line
        what = self._tok(i + 1)
        if what.upper != "TABLE":
            raise Blocked(f"ALTER {what.text} on line {line}: only ALTER TABLE #temp ADD ... is allowed")
        parts, j = self._read_name(i + 2)
        problem = self._write_target_problem(parts, table_var_ok=False)
        if problem:
            raise Blocked(f"ALTER TABLE {self._show(parts) or '?'}, {problem} (line {line})")
        if self._tok(j).upper != "ADD":
            raise Blocked(f"ALTER TABLE {self._show(parts)} {self._tok(j).text}: only ALTER TABLE #temp ADD ... "
                          f"is allowed (line {line})")
        end = self._find_end(j + 1)
        self.kinds.append("ALTER TABLE")
        self.regions.append((i, end, ()))
        return end

    # ---- reading a FROM clause -------------------------------------------------

    def _own_from(self, start: int, end: int) -> int | None:
        """Index of the first FROM in [start, end) that is outside brackets, or None."""
        for j in self._top_level(start, end):
            # "a IS DISTINCT FROM b" is a comparison, not a FROM clause.
            if self.toks[j].upper == "FROM" and self._tok(j - 1).upper != "DISTINCT":
                return j
        return None

    def _from_clause_end(self, from_at: int, end: int) -> int:
        """Index where the FROM clause that starts at from_at stops."""
        for j in self._top_level(from_at + 1, end):
            word = self.toks[j].upper
            # FROM t FOR SYSTEM_TIME AS OF ... (temporal tables) is still the FROM clause.
            if word == "FOR" and self._tok(j + 1).upper == "SYSTEM_TIME":
                continue
            if word in _FROM_CLAUSE_ENDS:
                return j
        return end

    def _table_sources(self, start: int, end: int) -> list[Source]:
        """List what a FROM clause reads. tokens[start:end] is the clause without the word FROM.

        A source starts straight after FROM, after a comma, after JOIN and after
        CROSS / OUTER APPLY. Between sources (the ON conditions) everything is
        skipped.
        """
        sources: list[Source] = []
        j = start
        want_source = True
        while j < end:
            t = self.toks[j]

            if not want_source:
                if self._is_punct(j, "("):
                    j = self.match[j] + 1
                    continue
                if (self._is_punct(j, ",") or t.upper == "JOIN"
                        or (t.upper == "APPLY" and self._tok(j - 1).upper in ("CROSS", "OUTER"))):
                    want_source = True
                j += 1
                continue

            want_source = False

            # ( ... ): a subquery, or joins grouped in brackets
            if self._is_punct(j, "("):
                close = self.match[j]
                if self._tok(j + 1).upper in ("SELECT", "WITH", "VALUES"):
                    alias, j = self._read_alias(close + 1, end)
                    sources.append(Source("derived", ("(subquery)",), alias))
                else:
                    sources.extend(self._table_sources(j + 1, close))
                    j = close + 1
                continue

            # OPENQUERY(server, '...') acts as a table. Its string was checked in the batch rules.
            if t.upper == "OPENQUERY" and self._is_punct(j + 1, "("):
                alias, j = self._read_alias(self.match[j + 1] + 1, end)
                sources.append(Source("function", ("OPENQUERY",), alias))
                continue

            parts, after = self._read_name(j)
            if not parts:
                sources.append(Source("unknown", (t.text or "?",), None))
                j += 1
                continue
            names = tuple(p.text if p else "" for p in parts)
            first = parts[0]
            if len(parts) == 1 and first.kind == WORD and first.text.startswith("@"):
                kind = "tablevar"
            else:
                kind = "object"
            if self._is_punct(after, "("):
                # name(...) is a function call, unless it is the old hint style: Run (NOLOCK)
                if self._tok(after + 1).upper not in _TABLE_HINT_WORDS:
                    kind = "function"
                after = self.match[after] + 1
            alias, j = self._read_alias(after, end)
            sources.append(Source(kind, names, alias))
        return sources

    def _read_alias(self, j: int, end: int) -> tuple[str | None, int]:
        """Read [AS] alias after a source, stepping over WITH (hints) on either side of it."""
        alias = None
        for _ in range(3):
            if j >= end:
                break
            t = self.toks[j]
            if t.upper == "AS" and j + 1 < end and self._is_name(self.toks[j + 1]):
                alias = self.toks[j + 1].text
                j += 2
            elif alias is None and self._is_alias_word(t):
                alias = t.text
                j += 1
            elif t.upper == "WITH" and self._is_punct(j + 1, "("):
                j = self.match[j + 1] + 1
            else:
                break
        return alias, j

    # =========================================================================
    # 4. PROD SCAN RULE
    # =========================================================================
    # PROD is the live system. The company rule for querying it is "always
    # constrain queries with TOP / WHERE and avoid full-table scans". So:
    #
    #   every SELECT with a FROM clause that reads a real table on live PROD
    #   needs a TOP, a WHERE or an OFFSET ... FETCH of its own.
    #
    # "Reads a real table on live PROD" means either of:
    #   - the SQL runs on prod (or inside an OPENQUERY to live PROD) and the
    #     SELECT reads anything other than:
    #       a #temp table or an @table variable
    #       a CTE defined in the same statement (the CTE's own SELECT is checked)
    #       a subquery in brackets (same: checked on its own)
    #       a function call, OPENQUERY included (its string is checked on its own)
    #       a catalog view or DMV (sys.*, INFORMATION_SCHEMA.*)
    #       a four-part name for a linked server that isn't live PROD
    #   - the SELECT reads a four-part name whose linked server is live PROD,
    #     whichever server the SQL runs on.
    #
    # The same goes for the FROM clause of an UPDATE / DELETE on a #temp table:
    # UPDATE x SET ... FROM #x x JOIN Run r ON ... reads Run just as a SELECT would.
    #
    # "Of its own" means on that SELECT, not on a subquery inside it or the query
    # around it. It is a nudge, not a proof: see the limits at the top of the file.

    def scan_rule(self) -> None:
        for start, end, ctes in self.regions:
            for i in range(start, end):
                if self.toks[i].upper == "SELECT":
                    self._scan_select(i, end, ctes)
        for verb_at, from_at, end, ctes in self.dml_froms:
            self._scan_dml(verb_at, from_at, end, ctes)

    def _scan_select(self, i: int, region_end: int, ctes: tuple) -> None:
        # This SELECT's own clauses run to the end of its bracket (for a subquery)
        # or of its statement, or to the next UNION / EXCEPT / INTERSECT.
        scope_end = min(region_end, self.close_of[i])
        for j in self._top_level(i + 1, scope_end):
            if self.toks[j].upper in _SET_OPERATORS:
                scope_end = j
                break

        from_at = self._own_from(i + 1, scope_end)
        if from_at is None:
            return                      # SELECT 1, SELECT @x = 5: reads no table

        # TOP comes straight after SELECT [DISTINCT | ALL].
        j = i + 1
        while self._tok(j).upper in ("DISTINCT", "ALL"):
            j += 1
        if self._tok(j).upper == "TOP":
            return
        # WHERE, or the FETCH of ORDER BY ... OFFSET ... FETCH.
        if any(self.toks[j].upper in ("WHERE", "FETCH") for j in self._top_level(from_at, scope_end)):
            return

        self._refuse_prod_scan(from_at, scope_end, ctes, f"the SELECT on line {self.toks[i].line}")

    def _scan_dml(self, verb_at: int, from_at: int, end: int, ctes: tuple) -> None:
        verb = self.toks[verb_at]
        if self._tok(verb_at + 1).upper == "TOP":
            return                      # UPDATE TOP (n) ...
        if any(self.toks[j].upper == "WHERE" for j in self._top_level(from_at, end)):
            return
        self._refuse_prod_scan(from_at, end, ctes, f"the {verb.upper} on line {verb.line}")

    def _refuse_prod_scan(self, from_at: int, scope_end: int, ctes: tuple, what: str) -> None:
        """Block if the FROM clause at from_at reads a real table on live PROD. Only called when there is no TOP / WHERE."""
        for s in self._table_sources(from_at + 1, self._from_clause_end(from_at, scope_end)):
            through = None
            if s.kind in ("tablevar", "derived", "function"):
                continue
            if s.kind == "object":
                if len(s.parts) >= 2 and s.parts[-2].upper() in _CATALOG_SCHEMAS:
                    continue
                if len(s.parts) == 4:
                    # Through a linked server: only live PROD is held to the rule.
                    if not self.policy.is_prod_link(s.parts[0]):
                        continue
                    through = s.parts[0]
                elif not self.scan_local:
                    continue            # a local table on a server that isn't PROD
                elif s.parts[-1].startswith("#"):
                    continue
                elif len(s.parts) == 1 and s.parts[0].upper() in ctes:
                    continue
            elif not self.scan_local:
                continue                # something the guard couldn't read, not on PROD
            where = "on prod" if through is None else f"on live PROD (through linked server {_show_name([through])})"
            raise Blocked(
                f"{where}, {what} reads {s.name} with no TOP or WHERE of its own. "
                "Add a WHERE or TOP (n) to it (PROD rule: no unconstrained scans)"
            )
