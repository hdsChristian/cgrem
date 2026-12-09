"""Tests for cgrem.guard. Offline: nothing here connects to a database.

Run with:  uv run pytest

Each group below is one rule of the guard. Every case is one line of SQL with a
comment saying what it proves. "dwh" is used wherever the PROD scan rule would
only get in the way; that rule has its own group near the end.
"""
import pytest

from cgrem.guard import Policy, Verdict, check

# The four servers as config.toml describes them, built by hand so these tests
# read no files. (tests/test_config.py checks config.toml itself.)
PROD_LINKS = ("PROD", "172.31.1.12")        # linked-server names that lead to live PROD
NEVER_LINKS = ("172.31.1.87",)              # the decommissioned old PROD
MYSQL_LINKS = ("BILLINGMYSQL",)             # the billing MySQL
PROD = Policy("prod", ("172.31.1.100",), PROD_LINKS, NEVER_LINKS, MYSQL_LINKS)
DWH = Policy("dwh", ("PROD", "BILLINGMYSQL"), PROD_LINKS, NEVER_LINKS, MYSQL_LINKS)
SANDBOX = Policy("sandbox", ("172.31.1.12", "172.31.1.247"), PROD_LINKS, NEVER_LINKS, MYSQL_LINKS)
SANDBOX_DWH = Policy("sandbox_dwh", ("172.31.1.152",), PROD_LINKS, NEVER_LINKS, MYSQL_LINKS)


def allowed(sql: str, server="dwh") -> Verdict:
    verdict = check(sql, server)
    assert verdict.allowed, f"expected ALLOWED but got: {verdict.reason}\n{sql}"
    assert verdict.reason == ""
    return verdict


def blocked(sql: str, expect: str = "", server="dwh") -> Verdict:
    """Assert the SQL is blocked, and that the reason mentions `expect`."""
    verdict = check(sql, server)
    assert not verdict.allowed, f"expected BLOCKED but it was allowed\n{sql}"
    assert verdict.reason.startswith("blocked: ")
    assert expect.lower() in verdict.reason.lower(), f"reason was: {verdict.reason}"
    return verdict


# =============================================================================
# The Verdict itself
# =============================================================================

def test_allowed_verdict_has_no_reason_and_lists_kinds():
    v = check("SET NOCOUNT ON; SELECT 1", "dwh")
    assert v == Verdict(True, "", ["SET", "SELECT"])


def test_blocked_reason_is_specific_and_fixable():
    # The wording the server will show Claude: what, on which object, and what is allowed instead.
    v = check("INSERT INTO dbo.Run (Id) VALUES (1)", "dwh")
    assert not v.allowed
    assert v.reason.startswith("blocked: INSERT into dbo.Run, only #temp tables and @table variables can be written")


def test_not_text_is_blocked():
    assert not check(None, "dwh").allowed


def test_very_deep_nesting_is_blocked_not_a_crash():
    # check() must always come back with a Verdict, whatever it is given.
    v = check("BEGIN " * 5000 + "SELECT 1" + " END" * 5000, "dwh")
    assert not v.allowed and "nested too deeply" in v.reason
    assert not check("SELECT " + "(" * 100000, "dwh").allowed


# =============================================================================
# 1. Lexer: comments, strings and quoted names can't fool the rules
# =============================================================================

@pytest.mark.parametrize("sql", [
    "SELECT 1 -- DROP TABLE dbo.Run",                              # keyword in a line comment
    "SELECT 1 /* EXEC sp_who */",                                  # keyword in a block comment
    "SELECT 1 /* outer /* inner */ still a comment: DELETE FROM dbo.Run */",   # nested comment: the first */ doesn't end it
    "SELECT 1 /* a /* b /* c */ */ */ + 2",                        # three levels deep
    "SELECT 'DROP TABLE dbo.Run'",                                 # keyword in a string
    "SELECT 'it''s; DELETE FROM dbo.Run'",                         # doubled quote keeps the string open
    "SELECT N'exec xp_cmdshell ''dir'''",                          # N'...' string
    "SELECT '''' + 'EXEC'",                                        # a string that is just one quote
    "SELECT [Update], [Delete], [Exec] FROM #t",                   # keywords as [quoted] column names
    "SELECT [a]]; DROP TABLE dbo.Run] FROM #t",                    # ]] inside a [name] is one ]
    'SELECT "Exec", "a""b" FROM #t',                               # "quoted" names, with "" inside
    "SELECT '--', 1",                                              # comment marker inside a string
    "SELECT '/*', 1",                                              # block-comment opener inside a string
    "SELECT 1 -- it's fine",                                       # a quote inside a comment opens nothing
    "SELECT 1 /* it's fine */",                                    # same, block comment
    "SELECT 'line one\nGO\nline three'",                           # GO on its own line, but inside a string
    "SELECT 0x1F, 1.5, 1e6, 2E-3, .5",                             # number formats
    "SELECT 'caf\u00e9 \u2615 \u2019quoted\u2019'",                # non-ASCII is fine inside a string
    "SELECT [Gr\u00f6\u00dfe] FROM #t",                            # and inside [brackets]
    "SELECT 1 -- caf\u00e9",                                       # and inside a comment
    "SELECT\t1\r\n,\r\n2",                                         # tabs and Windows line ends
])
def test_lexer_hides_what_it_should(sql):
    allowed(sql)


@pytest.mark.parametrize("sql, expect", [
    ("SELECT 1 /* never closed", "never closed"),                               # unterminated block comment
    ("SELECT 1 /* a /* b */", "never closed"),                                  # nested comment closed once, needs twice
    ("SELECT 'abc", "never closed"),                                            # unterminated string
    ("SELECT 'it''s", "never closed"),                                          # doubled quote is not a closing quote
    ("SELECT [abc FROM #t", "never closed"),                                    # unterminated [name]
    ('SELECT "abc FROM #t', "never closed"),                                    # unterminated "name"
    ("SELECT 1 /* x */ DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),              # keyword after the comment ends
    ("SELECT 1 /* a /* b */ */ DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),      # after a nested comment ends
    ("SELECT 'a' DROP TABLE dbo.Run --'", "DROP TABLE dbo.Run"),                # string closes early; the rest is live
    ("SELECT 'a''' DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),                  # 'a''' is a whole string
    ("SELECT [a]]] DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),                  # [a]]] is a whole name
    ("SELECT 1 -- note\rDROP TABLE dbo.Run", "DROP TABLE dbo.Run"),             # a bare CR ends a line comment
    ("SELECT 1 -- note\u2028DROP TABLE dbo.Run", "line-break"),                 # odd line break in a comment: refuse
    ("SELECT 1\u00a0FROM #t", "non-ASCII"),                                     # no-break space outside a string
    ("SELECT 1 FROM #t WHERE a = \u2019x\u2019", "non-ASCII"),                  # curly quotes are not quotes
    ("\uff33\uff25\uff2c\uff25\uff23\uff34 1", "non-ASCII"),                    # full-width look-alike letters
    ("SELECT 1EXEC", "number runs straight into a word"),                       # keyword glued to a number
    ("SELECT 1EDELETE FROM dbo.Run", "number runs straight into a word"),       # "1E" is a number to SQL Server
    ("SELECT 0x41G", "number runs straight into a word"),                       # hex then a letter
    ("{call sp_who}", "ODBC"),                                                  # ODBC call escape is an EXEC
    ("SELECT {fn NOW()}", "ODBC"),                                              # any ODBC escape
    ("SELECT ?", "unexpected character"),                                       # parameter marker
    ("SELECT 1 \\ 2", "unexpected character"),                                  # backslash
    ("SELECT 1 )", "no matching ("),                                            # stray )
    ("SELECT (1", "never closed"),                                              # unclosed (
    ("", "nothing to run"),                                                     # empty
    ("   \n\t ", "nothing to run"),                                             # only whitespace
    ("-- just a comment\n/* and another */", "nothing to run"),                 # only comments
])
def test_lexer_refuses_what_it_cannot_read(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 2. GO, and splitting a batch into statements
# =============================================================================

@pytest.mark.parametrize("sql", [
    "SELECT 1\nGO\nSELECT 2",              # the classic SSMS script
    "SELECT 1\ngo",                        # lower case, last line
    "SELECT 1\nGO 5",                      # GO with a repeat count
    "GO",                                  # nothing else
    "SELECT 1 /* c */\n   GO   -- c\n",    # spaces and comments around it
    "SELECT 1\r\nGO\r\nSELECT 2",          # Windows line ends
])
def test_go_on_its_own_line_is_blocked(sql):
    blocked(sql, "one batch at a time")


@pytest.mark.parametrize("sql", [
    "SELECT 1 go",                         # same line: an alias, not a separator
    "SELECT [GO] FROM #t",                 # a quoted column
    "SELECT Id go_live FROM #t",           # only part of a word
])
def test_go_elsewhere_is_fine(sql):
    allowed(sql)


@pytest.mark.parametrize("sql, kinds", [
    ("SELECT 1 SELECT 2", ["SELECT", "SELECT"]),                                        # no semicolon needed
    ("SELECT 1; SELECT 2;", ["SELECT", "SELECT"]),                                      # with semicolons
    ("SELECT 1;;; SELECT 2", ["SELECT", "SELECT"]),                                     # empty statements
    ("DECLARE @a int SET @a = 1 SELECT @a", ["DECLARE", "SET", "SELECT"]),              # three, no semicolons
    ("SET NOCOUNT ON SELECT 1", ["SET", "SELECT"]),                                     # SET option then SELECT
    ("SELECT 1 UNION ALL SELECT 2 UNION SELECT 3", ["SELECT"]),                         # UNION keeps it one statement
    ("SELECT 1 EXCEPT SELECT 2 INTERSECT SELECT 3", ["SELECT"]),                        # so do EXCEPT / INTERSECT
    ("SELECT CASE WHEN 1 = 1 THEN 1 ELSE 2 END x SELECT 2", ["SELECT", "SELECT"]),      # ELSE / END of a CASE end nothing
    ("WITH c AS (SELECT 1 a) SELECT a FROM c", ["WITH", "SELECT"]),                     # CTE + SELECT is one statement
    ("SELECT 1 a INTO #t; SELECT a FROM #t", ["SELECT INTO", "SELECT"]),                # SELECT INTO is its own kind
    ("INSERT INTO #t SELECT 1 SELECT 2", ["INSERT", "SELECT"]),                         # first SELECT belongs to the INSERT
    ("INSERT INTO #t VALUES (1) SELECT 2", ["INSERT", "SELECT"]),                       # after VALUES, a SELECT is new
    ("UPDATE #t SET a = 1 SET NOCOUNT ON", ["UPDATE", "SET"]),                          # the second SET is a statement
    ("IF 1 = 1 SELECT 1 ELSE SELECT 2", ["IF", "SELECT", "SELECT"]),                    # IF / ELSE
    ("IF 1 = 1 SELECT 1; ELSE SELECT 2;", ["IF", "SELECT", "SELECT"]),                  # ; before ELSE
    ("IF 1 = 1 BEGIN SELECT 1 SELECT 2 END ELSE BEGIN SELECT 3 END",
     ["IF", "BEGIN", "SELECT", "SELECT", "BEGIN", "SELECT"]),                           # blocks
    ("IF 1 = 1 IF 2 = 2 SELECT 1 ELSE SELECT 2", ["IF", "IF", "SELECT", "SELECT"]),     # nested IF
    ("IF 1 = 1 BEGIN SELECT 1 END ELSE IF 2 = 2 BEGIN SELECT 2 END ELSE BEGIN SELECT 3 END",
     ["IF", "BEGIN", "SELECT", "IF", "BEGIN", "SELECT", "BEGIN", "SELECT"]),            # ELSE IF chain
    ("BEGIN SELECT CASE WHEN 1 = 1 THEN 1 END END", ["BEGIN", "SELECT"]),               # CASE END inside BEGIN END
    ("IF CASE WHEN 1 = 1 THEN 1 ELSE 0 END = 1 SELECT 1", ["IF", "SELECT"]),            # CASE inside the IF condition
    ("DROP TABLE IF EXISTS #t SELECT 1", ["DROP TABLE", "SELECT"]),                     # the IF of IF EXISTS is not an IF
    ("PRINT 'a' PRINT 'b'", ["PRINT", "PRINT"]),                                        # PRINT
])
def test_statements_are_split(sql, kinds):
    assert allowed(sql).kinds == kinds


@pytest.mark.parametrize("sql, expect", [
    ("SELECT 1 DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),              # second statement with no semicolon
    ("SET NOCOUNT ON DELETE dbo.Run", "DELETE dbo.Run"),                # after each kind of allowed statement ...
    ("PRINT 1 DELETE dbo.Run", "DELETE dbo.Run"),
    ("DECLARE @t TABLE (a int) DELETE dbo.Run", "DELETE dbo.Run"),
    ("DECLARE @x int; SET @x = 1 DELETE dbo.Run", "DELETE dbo.Run"),
    ("SELECT 1 a INTO #x DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),
    ("INSERT INTO #x SELECT 1 INSERT INTO dbo.Run SELECT 2", "INSERT into dbo.Run"),
    ("UPDATE x SET a = 1 FROM #x x DELETE FROM dbo.Run", "DELETE dbo.Run"),
    ("DROP TABLE IF EXISTS #x DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),
    ("TRUNCATE TABLE #x TRUNCATE TABLE dbo.Run", "TRUNCATE TABLE dbo.Run"),
    ("CREATE TABLE #x (a int) CREATE TABLE dbo.y (a int)", "CREATE TABLE dbo.y"),
    ("CREATE INDEX ix ON #x (a) DROP INDEX ix ON dbo.Run", "DROP INDEX"),
    ("ALTER TABLE #x ADD b int ALTER TABLE dbo.Run ADD c int", "ALTER TABLE dbo.Run"),
    ("WITH c AS (SELECT 1 a) SELECT * FROM c DELETE dbo.Run", "DELETE dbo.Run"),
    ("SELECT * FROM #x OPTION (RECOMPILE) DELETE dbo.Run", "DELETE dbo.Run"),
    ("BEGIN SELECT 1 END DELETE dbo.Run", "DELETE dbo.Run"),            # ... after a block
    ("IF 1 = 1 BEGIN DELETE dbo.Run END", "DELETE dbo.Run"),            # inside a block
    ("IF 1 = 1 SELECT 1 ELSE DELETE dbo.Run", "DELETE dbo.Run"),        # in the ELSE
    ("SELECT CASE WHEN 1 = 1 THEN 1 ; DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),   # an unfinished CASE swallows nothing
    ("SELECT CASE DELETE FROM dbo.Run END", "DELETE dbo.Run"),
    ("DROP TABLE #x, #y dbo.Run", "can't tell what statement starts"),  # junk after a complete statement
    ("TRUNCATE TABLE #x WITH (PARTITIONS (1))", "can't read the WITH"),
    ("SELECT 1 FROM #x FOR UPDATE", "can't read the UPDATE"),           # not T-SQL; the UPDATE is still checked
    ("SELECT a FROM #t DELETE FROM dbo.Run", "DELETE dbo.Run"),         # same, after a FROM clause
    ("SELECT 1 x UPDATE dbo.Run SET Notes = ''", "UPDATE dbo.Run"),     # same, after an alias
    ("BEGIN SELECT 1", "has no END"),                                   # BEGIN left open
    ("SELECT 1 END", "no matching BEGIN"),                              # stray END
    ("ELSE SELECT 1", "no matching IF"),                                # stray ELSE
    ("IF 1 = 1", "needs a condition and then an allowed statement"),    # IF with nothing to run
    ("IF SELECT 1", "needs a condition"),                               # IF with no condition
    ("IF 1 = 1 SELECT 1 ELSE", "ends where a statement was expected"),  # ELSE with nothing after it
    ("(SELECT 1)", "can't tell what statement starts"),                 # known limit: must start with a keyword
    ("FROM #t SELECT 1", "can't tell what statement starts"),           # not a statement
    ("done: SELECT 1", "can't tell what statement starts"),             # a label
])
def test_bad_statement_shapes_are_blocked(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 3. Allowed statement kinds
# =============================================================================

@pytest.mark.parametrize("sql", [
    "SELECT 1",                                                                 # the simplest read
    "SELECT r.Id, r.Round FROM cln.ArctechRun r WHERE r.ReportingDate = '2026-11-25'",   # an ordinary query
    "SELECT * FROM HDSDWH.rpt.EquipmentCurrent",                                # three-part name
    "SELECT * FROM [HDSRouting-V2].dbo.Run WHERE Id = 1",                       # three-part, quoted database
    "SELECT * FROM HDSDWH..Calendar",                                           # schema left out
    "WITH a AS (SELECT 1 x), b (y) AS (SELECT x FROM a) SELECT * FROM a JOIN b ON b.y = a.x",   # two CTEs, column list
    "WITH n AS (SELECT 1 i UNION ALL SELECT i + 1 FROM n WHERE i < 10) SELECT i FROM n OPTION (MAXRECURSION 100)",  # recursive
    "DECLARE @d date = '2026-11-25', @n int",                                   # scalars
    "DECLARE @t TABLE (Id int PRIMARY KEY, Name nvarchar(50) NOT NULL DEFAULT '')",   # table variable
    "DECLARE @n int = (SELECT COUNT(*) FROM #t)",                               # subquery as the default
    "DECLARE @a int; SET @a = 5; SET @a += 1; SELECT @a",                       # SET @var
    "DECLARE @a int; SELECT @a = MAX(Id) FROM #t; PRINT @a",                    # SELECT @var = ...
    "PRINT 'rows: ' + CAST(@@ROWCOUNT AS varchar(10))",                         # PRINT
    "IF EXISTS (SELECT 1 FROM #t) SELECT 'yes' ELSE SELECT 'no'",               # IF EXISTS
    "IF OBJECT_ID('tempdb..#t') IS NOT NULL DROP TABLE #t",                     # the old drop-if-exists
    "IF (SELECT COUNT(*) FROM #t) > 0 BEGIN PRINT 'some' END",                  # subquery in the condition
    "BEGIN SELECT 1; SELECT 2; END",                                            # a plain block
    "SELECT TOP 5 WITH TIES Id FROM #t ORDER BY Id",                            # WITH TIES is not a CTE
    "SELECT a, COUNT(*) FROM #t GROUP BY a WITH ROLLUP",                        # WITH ROLLUP is not a CTE
    "SELECT Id FROM #t ORDER BY Id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY",      # FETCH in paging
    "SELECT Id FROM #t ORDER BY Id OFFSET 0 ROWS FETCH FIRST 1 ROW ONLY",       # FETCH after ROW
    "SELECT * FROM cln.ArctechRun r WITH (NOLOCK) WHERE r.Id = 1",              # NOLOCK
    "SELECT * FROM cln.ArctechRun (NOLOCK) WHERE Id = 1",                       # old-style hint with no WITH
    "SELECT * FROM cln.ArctechRun r WITH (READUNCOMMITTED, INDEX(1)) WHERE r.Id = 1",   # INDEX hint
    "SELECT * FROM cln.ArctechRun r WITH (FORCESEEK) WHERE r.Id = 1",           # FORCESEEK
    "SELECT * FROM rpt.SomeIndexedView WITH (NOEXPAND)",                        # NOEXPAND
])
def test_reads_and_scripting_are_allowed(sql):
    allowed(sql)


@pytest.mark.parametrize("sql", [
    "SET NOCOUNT ON",                                       # each option on the allowlist
    "SET NOCOUNT OFF",
    "SET DATEFIRST 1",
    "SET DATEFORMAT dmy",
    "SET LANGUAGE British",
    "SET LANGUAGE N'us_english'",
    "SET ANSI_NULLS ON",
    "SET ANSI_WARNINGS OFF",
    "SET ANSI_PADDING ON",
    "SET QUOTED_IDENTIFIER ON",
    "SET ARITHABORT ON",
    "SET CONCAT_NULL_YIELDS_NULL ON",
    "SET ANSI_NULLS, ANSI_WARNINGS, QUOTED_IDENTIFIER ON",  # several in one SET
    "SET STATISTICS IO ON",
    "SET STATISTICS TIME OFF",
    "SET STATISTICS IO, TIME ON",
    "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
    "SET TRANSACTION ISOLATION LEVEL SNAPSHOT",
    "set nocount on; set transaction isolation level read uncommitted; select 1",   # lower case
])
def test_set_options_on_the_allowlist(sql):
    allowed(sql)


@pytest.mark.parametrize("sql, expect", [
    ("SET IDENTITY_INSERT #t ON", "SET IDENTITY_INSERT"),                       # would let an INSERT set identity values
    ("SET LOCK_TIMEOUT 5000", "SET LOCK_TIMEOUT"),                              # the server's job
    ("SET DEADLOCK_PRIORITY HIGH", "SET DEADLOCK_PRIORITY"),                    # must stay the deadlock victim
    ("SET ROWCOUNT 10", "SET ROWCOUNT"),
    ("SET CONTEXT_INFO 0x01", "SET CONTEXT_INFO"),
    ("SET XACT_ABORT OFF", "SET XACT_ABORT"),
    ("SET IMPLICIT_TRANSACTIONS ON", "SET IMPLICIT_TRANSACTIONS"),
    ("SET NOEXEC ON", "SET NOEXEC"),
    ("SET SHOWPLAN_XML ON", "SET SHOWPLAN_XML"),
    ("SET STATISTICS XML ON", "SET STATISTICS"),                                # only IO and TIME
    ("SET NOCOUNT", "must end with ON or OFF"),                                 # no ON / OFF
    ("SET NOCOUNT, XACT_ABORT ON", "SET XACT_ABORT"),                           # an allowed option can't carry another
    ("SET NOCOUNT ON, XACT_ABORT ON", ""),                                      # not valid T-SQL either way
    ("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE", "READ UNCOMMITTED or SNAPSHOT"),   # holds range locks
    ("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "READ UNCOMMITTED or SNAPSHOT"),
    ("SET TRANSACTION ISOLATION LEVEL READ COMMITTED", "READ UNCOMMITTED or SNAPSHOT"),
])
def test_other_set_options_are_blocked(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 4. Writes to #temp tables and @table variables: allowed
# =============================================================================

@pytest.mark.parametrize("sql", [
    "CREATE TABLE #x (Id int PRIMARY KEY, Name nvarchar(50) NULL)",                         # create
    "CREATE TABLE [#x] (Id int)",                                                           # [#x] is still a temp table
    "SELECT r.Id INTO #x FROM cln.ArctechRun r WHERE r.Id < 10",                            # SELECT INTO
    "INSERT INTO #x VALUES (1, 'a')",                                                       # INSERT VALUES
    "INSERT #x (Id) VALUES (1), (2)",                                                       # INTO is optional
    "INSERT INTO #x (Id) SELECT r.Id FROM cln.ArctechRun r WHERE r.Id < 10",                # INSERT SELECT
    "INSERT INTO #x (Id) SELECT 1 UNION ALL SELECT 2",                                      # INSERT with a UNION
    "INSERT TOP (5) INTO #x SELECT Id FROM #y",                                             # INSERT TOP
    "INSERT INTO #x DEFAULT VALUES",                                                        # DEFAULT VALUES
    "DECLARE @t TABLE (Id int); INSERT INTO @t VALUES (1); INSERT @t SELECT 2",             # table variable
    "UPDATE #x SET Name = 'b' WHERE Id = 1",                                                # UPDATE by name
    "UPDATE TOP (5) #x SET Name = 'b'",                                                     # UPDATE TOP
    "UPDATE @t SET Id = Id + 1",                                                            # table variable
    "UPDATE x SET x.Name = r.Notes FROM #x x JOIN cln.ArctechRun r ON r.Id = x.Id",         # alias, temp table first
    "UPDATE x SET x.Name = r.Notes FROM cln.ArctechRun r JOIN #x AS x ON r.Id = x.Id",      # alias, temp table joined in
    "UPDATE x SET Name = '' FROM cln.ArctechRun r, #x x WHERE r.Id = x.Id",                 # comma join
    "UPDATE x SET Name = '' FROM (#x x JOIN cln.ArctechRun r ON r.Id = x.Id)",              # joins grouped in brackets
    "UPDATE x SET Name = '' FROM #x x WITH (NOLOCK) WHERE x.Id = 1",                        # hint after the alias
    "UPDATE t SET Id = 0 FROM @t t WHERE t.Id < 0",                                         # alias of a table variable
    "UPDATE Run SET a = 1 FROM #x Run",                                                     # the alias wins over a real table of that name
    "UPDATE [x] SET a = 1 FROM #x x",                                                       # [x] and x are the same name
    "UPDATE x SET a = 1 OUTPUT deleted.a, inserted.a FROM #x x",                            # OUTPUT before the FROM
    "DELETE FROM x FROM cln.ArctechRun r JOIN #x x ON x.Id = r.Id",                         # two-FROM form, temp table joined in
    "UPDATE #x SET Name = r.Notes FROM #x JOIN cln.ArctechRun r ON r.Id = #x.Id",           # no alias: the name itself
    "UPDATE #x SET Name = (SELECT MAX(r.Notes) FROM cln.ArctechRun r WHERE r.Id = #x.Id)",  # subquery in SET
    "DELETE FROM #x WHERE Id = 1",                                                          # DELETE FROM
    "DELETE #x",                                                                            # FROM is optional
    "DELETE TOP (10) FROM #x",                                                              # DELETE TOP
    "DELETE FROM @t WHERE Id = 1",                                                          # table variable
    "DELETE x FROM #x x JOIN cln.ArctechRun r ON r.Id = x.Id",                              # alias form
    "DELETE FROM x FROM #x x WHERE x.Id = 1",                                               # two-FROM form
    "TRUNCATE TABLE #x",                                                                    # truncate
    "DROP TABLE #x",                                                                        # drop
    "DROP TABLE IF EXISTS #x",                                                              # drop if exists
    "DROP TABLE IF EXISTS #a, #b",                                                          # several at once
    "CREATE INDEX ix ON #x (Id)",                                                           # index
    "CREATE UNIQUE CLUSTERED INDEX ix ON #x (Id)",                                          # unique clustered
    "CREATE NONCLUSTERED INDEX ix ON #x (Id) INCLUDE (Name) WHERE Id > 0 WITH (FILLFACTOR = 90)",   # the lot
    "CREATE CLUSTERED COLUMNSTORE INDEX cci ON #x",                                         # columnstore
    "ALTER TABLE #x ADD Extra int NULL",                                                    # add a column
    "ALTER TABLE #x ADD CONSTRAINT pk PRIMARY KEY (Id)",                                    # add a constraint
    "ALTER TABLE #x ADD INDEX ix (Id)",                                                     # add an index
    "UPDATE #x SET Name = '' OUTPUT inserted.Id INTO #log",                                 # OUTPUT INTO a temp table
    "DELETE FROM #x OUTPUT deleted.Id INTO @ids",                                           # OUTPUT INTO a table variable
    "INSERT INTO #x OUTPUT inserted.Id INTO @ids (Id) SELECT 1",                            # on an INSERT
    "DELETE FROM #x OUTPUT deleted.*",                                                      # OUTPUT with no INTO: just rows back
    "WITH c AS (SELECT r.Id FROM cln.ArctechRun r WHERE r.Id < 10) INSERT INTO #x SELECT Id FROM c",        # CTE feeding INSERT
    "WITH c AS (SELECT r.Id FROM cln.ArctechRun r WHERE r.Id < 10) UPDATE x SET Name = '' FROM #x x JOIN c ON c.Id = x.Id",  # UPDATE
    "WITH c AS (SELECT r.Id FROM cln.ArctechRun r WHERE r.Id < 10) DELETE x FROM #x x JOIN c ON c.Id = x.Id",                # DELETE
])
def test_temp_writes_are_allowed(sql):
    allowed(sql)


def test_a_whole_temp_table_script():
    # The kind of batch Claude sends for a multi-step probe.
    v = allowed("""
        SET NOCOUNT ON;
        DROP TABLE IF EXISTS #runs;

        SELECT
              r.Id RunId
            , r.ReportingDate
        INTO #runs
        FROM cln.ArctechRun r
        WHERE r.ReportingDate >= '2026-11-01';

        CREATE CLUSTERED INDEX ix ON #runs (RunId);

        UPDATE x
        SET x.ReportingDate = NULL
        FROM #runs x
        WHERE x.RunId < 0;

        DELETE FROM #runs WHERE ReportingDate IS NULL;

        SELECT COUNT(*) Runs FROM #runs;
    """)
    assert v.kinds == ["SET", "DROP TABLE", "SELECT INTO", "CREATE INDEX", "UPDATE", "DELETE", "SELECT"]


# =============================================================================
# 5. Writes to anything else: blocked
# =============================================================================

@pytest.mark.parametrize("sql, expect", [
    ("INSERT INTO dbo.Run (Id) VALUES (1)", "INSERT into dbo.Run"),                 # a real table
    ("INSERT Run (Id) VALUES (1)", "INSERT into Run"),                              # no INTO, no schema
    ("INSERT INTO [Run] SELECT 1", "INSERT into Run"),                              # quoted
    ("INSERT INTO HDSDWH.cln.ArctechRun SELECT 1", "INSERT into HDSDWH.cln.ArctechRun"),   # three-part
    ("INSERT INTO [@t] VALUES (1)", "INSERT into @t"),                              # [@t] is a real table called @t
    ("INSERT INTO @@x VALUES (1)", "INSERT into @@x"),                              # @@ is not a table variable
    ("INSERT INTO ##g VALUES (1)", "global temp"),                                  # global temp
    ("INSERT INTO tempdb..#x VALUES (1)", "plain #x"),                              # must be the plain name
    ("INSERT INTO dbo.#x VALUES (1)", "plain #x"),
    ("UPDATE dbo.Run SET Notes = ''", "UPDATE dbo.Run"),                            # UPDATE a real table
    ("UPDATE Run SET Notes = '' WHERE Id = 1", "UPDATE Run"),
    ("UPDATE [Run] SET Notes = ''", "UPDATE Run"),
    ("UPDATE ##g SET a = 1", "global temp"),
    ("UPDATE STATISTICS dbo.Run", "UPDATE STATISTICS"),                             # not a data write, still not a read
    ("DELETE FROM dbo.Run", "DELETE dbo.Run"),                                      # DELETE a real table
    ("DELETE Run WHERE Id = 1", "DELETE Run"),
    ("DELETE TOP (5) FROM Run", "DELETE Run"),
    ("DELETE FROM ##g", "global temp"),
    ("TRUNCATE TABLE dbo.Run", "TRUNCATE TABLE dbo.Run"),                           # TRUNCATE
    ("TRUNCATE TABLE @t", "only #temp tables are allowed here"),                    # can't truncate a table variable
    ("DROP TABLE dbo.Run", "DROP TABLE dbo.Run"),                                   # DROP
    ("DROP TABLE IF EXISTS Run", "DROP TABLE Run"),
    ("DROP TABLE #a, dbo.Run", "DROP TABLE dbo.Run"),                               # second name in the list
    ("DROP TABLE ##g", "global temp"),
    ("DROP PROCEDURE dbo.p", "DROP PROCEDURE"),                                     # DROP anything else
    ("DROP VIEW rpt.v", "DROP VIEW"),
    ("DROP INDEX ix ON #x", "DROP INDEX"),                                          # not on the list, even for #temp
    ("DROP DATABASE HDSDWH", "DROP DATABASE"),
    ("DROP LOGIN bob", "DROP LOGIN"),
    ("CREATE TABLE dbo.x (a int)", "CREATE TABLE dbo.x"),                           # CREATE a real table
    ("CREATE TABLE x (a int)", "CREATE TABLE x"),
    ("CREATE TABLE ##g (a int)", "global temp"),
    ("CREATE INDEX ix ON dbo.Run (Id)", "CREATE INDEX on dbo.Run"),                 # index on a real table
    ("CREATE UNIQUE NONCLUSTERED INDEX ix ON Run (Id)", "CREATE INDEX on Run"),
    ("CREATE PROCEDURE dbo.p AS SELECT 1", "CREATE PROCEDURE"),                     # CREATE anything else
    ("CREATE PROC dbo.p AS SELECT 1", "CREATE PROC"),
    ("CREATE VIEW rpt.v AS SELECT 1 a", "CREATE VIEW"),
    ("CREATE FUNCTION dbo.f() RETURNS int AS BEGIN RETURN 1 END", ""),
    ("CREATE OR ALTER VIEW rpt.v AS SELECT 1 a", "CREATE OR"),
    ("CREATE LOGIN bob WITH PASSWORD = 'x'", "CREATE LOGIN"),
    ("CREATE USER bob FOR LOGIN bob", "CREATE USER"),
    ("CREATE SCHEMA x", "CREATE SCHEMA"),
    ("CREATE SYNONYM s FOR dbo.Run", "CREATE SYNONYM"),
    ("CREATE TYPE dbo.t AS TABLE (a int)", "CREATE TYPE"),
    ("CREATE STATISTICS s ON dbo.Run (Id)", "CREATE STATISTICS"),
    ("ALTER TABLE dbo.Run ADD x int", "ALTER TABLE dbo.Run"),                       # ALTER a real table
    ("ALTER TABLE #x DROP COLUMN a", "only ALTER TABLE #temp ADD"),                 # only ADD on #temp
    ("ALTER TABLE #x SWITCH TO dbo.Run", "only ALTER TABLE #temp ADD"),             # SWITCH moves rows out
    ("ALTER VIEW rpt.v AS SELECT 1 a", "ALTER VIEW"),                               # ALTER anything else
    ("ALTER PROCEDURE dbo.p AS SELECT 1", "ALTER PROCEDURE"),
    ("ALTER DATABASE HDSDWH SET RECOVERY SIMPLE", "ALTER DATABASE"),
    ("ALTER LOGIN bob DISABLE", "ALTER LOGIN"),
    ("ALTER ROLE db_owner ADD MEMBER bob", "ALTER ROLE"),
    ("ALTER INDEX ALL ON dbo.Run REBUILD", "ALTER INDEX"),
    ("SELECT * INTO dbo.Copy FROM #x", "INTO dbo.Copy"),                            # SELECT INTO a real table
    ("SELECT * INTO Copy FROM #x", "INTO Copy"),
    ("SELECT 1 a INTO ##g", "global temp"),
    ("SELECT 1 a INTO @t", "INSERT INTO ... SELECT"),                               # SELECT INTO can't fill a table variable
    ("UPDATE #x SET a = 1 OUTPUT inserted.a INTO dbo.Log", "INTO dbo.Log"),         # OUTPUT INTO a real table
    ("DELETE FROM #x OUTPUT deleted.* INTO dbo.Log", "INTO dbo.Log"),
    ("INSERT INTO #x OUTPUT inserted.Id INTO dbo.Log SELECT 1", "INTO dbo.Log"),
])
def test_writes_to_real_objects_are_blocked(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 6. UPDATE / DELETE through an alias: the target must be proven
# =============================================================================

@pytest.mark.parametrize("sql, expect", [
    ("UPDATE r SET Notes = '' FROM dbo.Run r JOIN #x x ON x.Id = r.Id", "alias for dbo.Run"),   # alias of the real table
    ("UPDATE r SET Notes = '' FROM #x x JOIN dbo.Run r ON x.Id = r.Id", "alias for dbo.Run"),   # same, joined second
    ("UPDATE r SET Notes = '' FROM #x x, dbo.Run AS r WHERE x.Id = r.Id", "alias for dbo.Run"), # comma join
    ("DELETE r FROM dbo.Run r JOIN #x x ON x.Id = r.Id", "alias for dbo.Run"),                  # DELETE alias form
    ("DELETE FROM r FROM dbo.Run r JOIN #x x ON x.Id = r.Id", "alias for dbo.Run"),             # two-FROM form
    ("UPDATE t SET a = 1", "UPDATE t"),                                                         # no FROM: t is a real table
    ("UPDATE t SET a = 1 FROM #x JOIN dbo.Run r ON r.Id = #x.Id", "couldn't find it"),          # alias not in the FROM
    ("UPDATE t SET a = 1 SELECT 1 FROM #x t", "UPDATE t"),                                      # the FROM belongs to the next statement
    ("UPDATE t SET a = (SELECT MAX(a) FROM #x t)", "UPDATE t"),                                 # alias only inside a subquery
    ("UPDATE t SET a = 1 FROM (SELECT * FROM #x t) d", "UPDATE t"),                             # alias only inside a derived table
    ("UPDATE d SET a = 1 FROM (SELECT * FROM dbo.Run) d", "alias for (subquery)"),              # writes through a subquery
    ("UPDATE f SET a = 1 FROM dbo.SomeFunction(1) f", "alias for dbo.SomeFunction"),            # through a function
    ("UPDATE t SET a = 1 FROM #x T", "same letter case"),                                       # t vs T: different on a case-sensitive DB
    ("UPDATE Run SET a = 1 FROM dbo.Run JOIN #x x ON x.Id = Run.Id", "is dbo.Run in the FROM clause"),   # no alias: the table's own name
    ("UPDATE x SET a = 1 FROM #y x JOIN dbo.x ON 1 = 1", "is dbo.x in the FROM clause"),        # alias x and a real table x
    ("UPDATE x SET a = 1 FROM tempdb..#x x", "alias for tempdb..#x"),                           # known limit: plain #x only
    ("UPDATE x SET a = 1 FROM #y y CROSS APPLY dbo.Run x", "alias for dbo.Run"),                # after APPLY
    ("UPDATE x SET a = 1 FROM #y y OUTER APPLY (SELECT * FROM dbo.Run) x", "alias for (subquery)"),
    ("DECLARE @t TABLE (a int); UPDATE @t SET a = 1 FROM dbo.Run @t", "alias for dbo.Run"),     # @t as an alias
    ("UPDATE x SET a = 1 FROM #x x JOIN dbo.Run x ON 1 = 1", "alias for dbo.Run"),              # the alias used twice
    ("UPDATE #x SET a = 1 FROM dbo.Run #x", "alias for dbo.Run"),                               # a real table aliased as #x
    ("UPDATE #x SET a = 1 FROM dbo.Run AS [#x]", "alias for dbo.Run"),                          # same, quoted
    ("DELETE #x FROM dbo.Run #x", "alias for dbo.Run"),                                         # DELETE version
    ("DELETE FROM #x FROM dbo.Run AS #x", "alias for dbo.Run"),
    ("UPDATE #x SET a = 1 FROM #x JOIN dbo.Run r ON 1 = 1 CROSS JOIN (dbo.Other #x)", "alias"), # buried in brackets
    ("UPDATE #x SET a = 1 FROM dbo.Run PIVOT (MAX(a) FOR b IN ([1])) #x", "used as an alias"),  # a shape step 1 doesn't parse
    ("WITH c AS (SELECT * FROM dbo.Run) UPDATE c SET Notes = ''", "UPDATE c"),                  # writes through a CTE
    ("WITH c AS (SELECT * FROM dbo.Run) DELETE FROM c", "DELETE c"),
    ("WITH c AS (SELECT * FROM dbo.Run) UPDATE x SET Notes = '' FROM c x", "alias for c"),      # alias of a CTE
    ("WITH #x AS (SELECT * FROM dbo.Run) UPDATE #x SET Notes = ''", "CTE can't be named #x"),   # a CTE dressed as a temp table
    ("WITH [#x] AS (SELECT * FROM dbo.Run) DELETE FROM #x", "CTE can't be named #x"),
    ("WITH #x AS (SELECT * FROM dbo.Run) INSERT INTO #x SELECT 1", "CTE can't be named #x"),
    ("UPDATE dbo.#x SET a = 1", "plain #x"),                                                    # multi-part target
])
def test_unproven_targets_are_blocked(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 7. Blocked wherever they appear
# =============================================================================

@pytest.mark.parametrize("sql, expect", [
    ("EXEC sp_who", "EXEC is blocked"),                                         # EXEC
    ("EXECUTE dbo.SomeProc @a = 1", "EXECUTE is blocked"),
    ("exec('drop table dbo.Run')", "EXEC is blocked"),                          # dynamic SQL, lower case
    ("SELECT 1; EXEC sp_who", "EXEC is blocked"),                               # after a harmless statement
    ("SELECT 1 EXEC sp_who", "EXEC is blocked"),                                # with no semicolon
    ("IF 1 = 1 EXEC sp_who", "EXEC is blocked"),                                # inside IF
    ("BEGIN EXEC sp_who END", "EXEC is blocked"),                               # inside a block
    ("INSERT INTO #x EXEC sp_who", "EXEC is blocked"),                          # INSERT ... EXEC
    ("DECLARE @s nvarchar(100) = N'x'; EXEC sp_executesql @s", "EXEC is blocked"),
    ("EXECUTE AS LOGIN = 'sa'", "EXECUTE is blocked"),                          # impersonation
    ("sp_who", "would run a stored procedure"),                                 # bare procedure name
    ("sp_executesql N'drop table dbo.Run'", "would run a stored procedure"),
    ("xp_cmdshell 'dir'", "would run a stored procedure"),
    ("dbo.SomeProc 1, 2", "counts as an EXEC"),                                 # any bare name
    ("MERGE #x AS t USING #y AS s ON s.Id = t.Id WHEN MATCHED THEN UPDATE SET t.a = s.a;", "MERGE is blocked"),   # even on #temp
    ("GRANT SELECT ON dbo.Run TO bob", "permission changes"),
    ("REVOKE SELECT ON dbo.Run FROM bob", "permission changes"),
    ("DENY SELECT ON dbo.Run TO bob", "permission changes"),
    ("BACKUP DATABASE HDSDWH TO DISK = 'x.bak'", "BACKUP and RESTORE"),
    ("RESTORE DATABASE HDSDWH FROM DISK = 'x.bak'", "BACKUP and RESTORE"),
    ("DBCC FREEPROCCACHE", "DBCC"),
    ("KILL 55", "KILL"),
    ("SHUTDOWN", "SHUTDOWN"),
    ("RECONFIGURE", "RECONFIGURE"),
    ("CHECKPOINT", "CHECKPOINT"),
    ("WAITFOR DELAY '00:00:10'", "WAITFOR"),
    ("SELECT 1 WAITFOR DELAY '00:00:10'", "WAITFOR"),
    ("USE master", "USE is blocked"),
    ("USE [HDSRouting-V2]; SELECT 1", "USE is blocked"),
    ("BEGIN TRAN", "transaction control"),                                      # transactions
    ("BEGIN TRANSACTION; SELECT 1; COMMIT", "transaction control"),
    ("BEGIN DISTRIBUTED TRANSACTION", "transaction control"),
    ("COMMIT", "transaction control"),
    ("COMMIT TRAN", "transaction control"),
    ("ROLLBACK", "transaction control"),
    ("SELECT 1; ROLLBACK TRANSACTION", "transaction control"),
    ("SAVE TRAN sp1", "transaction control"),
    ("SELECT * FROM OPENQUERY(LNK, 'SELECT 1')", "not a linked server"),        # other servers and files
    ("SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", "OPENROWSET"),
    ("SELECT * FROM OPENDATASOURCE('SQLNCLI', 'x').db.dbo.t", "OPENDATASOURCE"),
    ("SELECT * FROM OPENXML(@h, '/a', 1)", "OPENXML"),
    ("BULK INSERT #x FROM 'c:\\x.csv'", "BULK INSERT"),
    ("WHILE 1 = 1 SELECT 1", "WHILE"),                                          # not on the allowed list
    ("SELECT 1 RETURN", "RETURN"),
    ("GOTO done", "GOTO"),
    ("RAISERROR('x', 16, 1)", "RAISERROR"),
    ("THROW 50000, 'x', 1", "can't tell what statement starts"),
    ("BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH", "TRY / CATCH"),
    ("DECLARE c CURSOR FOR SELECT 1", "cursors"),                               # cursors
    ("OPEN c", "cursors"),
    ("FETCH NEXT FROM c INTO @a", "FETCH"),
    ("CLOSE c", "cursors"),
    ("DEALLOCATE c", "cursors"),
    ("DISABLE TRIGGER ALL ON dbo.Run", "trigger"),
    ("SELECT NEXT VALUE FOR dbo.Seq", "NEXT VALUE FOR"),                        # moves a sequence on
    ("REVERT", "REVERT"),
    ("SELECT * FROM (DELETE FROM dbo.Run OUTPUT deleted.*) x", "can't check"),  # a write hidden in a subquery
    ("INSERT INTO #x SELECT u.Id FROM (UPDATE dbo.Run SET Notes = '' OUTPUT inserted.Id) u", "can't check"),
    ("CREATE TABLE #x (Id int REFERENCES dbo.Run (Id) ON DELETE CASCADE)", "can't check"),   # known limit
])
def test_blocked_everywhere(sql, expect):
    blocked(sql, expect)


@pytest.mark.parametrize("sql", [
    "SELECT * FROM LNK.HDSDWH.dbo.Run",                # linked server
    "SELECT * FROM [LNK].[HDSDWH].[dbo].[Run]",        # quoted
    "SELECT * FROM LNK.HDSDWH..Run",                   # schema left out: still three dots
    "SELECT * FROM LNK...Run",                         # two parts left out
    "SELECT * FROM [LNK] . HDSDWH . dbo . Run",        # spaces around the dots
    "SELECT * FROM LNK./* c */HDSDWH.dbo.Run",         # a comment inside the name
    "INSERT INTO #x SELECT * FROM LNK.HDSDWH.dbo.Run WHERE Id = 1",   # as the source of an INSERT
    "SELECT HDSDWH.dbo.Run.Id FROM HDSDWH.dbo.Run",    # known limit: a four-part column reads the same
])
def test_four_part_names_are_blocked(sql):
    blocked(sql, "four parts")


@pytest.mark.parametrize("sql", [
    "SELECT r.Id FROM HDSDWH.dbo.Run r",               # three-part table, two-part column
    "SELECT dbo.Run.Id FROM dbo.Run",                  # three-part column
    "SELECT x.c.value('.', 'int') FROM #t x",          # xml method on alias.column
    "SELECT 1.5 + t.a FROM #t t",                      # a decimal point is not a name dot
])
def test_shorter_names_are_fine(sql):
    allowed(sql)


# =============================================================================
# 8. Hints
# =============================================================================

@pytest.mark.parametrize("hint", [
    "TABLOCK", "TABLOCKX", "UPDLOCK", "XLOCK", "HOLDLOCK", "PAGLOCK", "ROWLOCK",
    "SERIALIZABLE", "REPEATABLEREAD", "READCOMMITTEDLOCK",
])
def test_lock_hints_are_blocked(hint):
    blocked(f"SELECT * FROM dbo.Run r WITH ({hint}) WHERE r.Id = 1", hint)        # WITH (hint)
    blocked(f"SELECT * FROM dbo.Run r WITH (NOLOCK, {hint.lower()}) WHERE r.Id = 1", hint)   # second in the list, lower case
    blocked(f"SELECT * FROM dbo.Run ({hint}) WHERE Id = 1", hint)                 # old style, no WITH


@pytest.mark.parametrize("sql", [
    "SELECT * FROM dbo.Run HOLDLOCK WHERE Id = 1",                     # bare, no brackets at all
    "SELECT * FROM dbo.Run level HOLDLOCK WHERE Id = 1",               # "level" as an alias doesn't excuse it
    "INSERT INTO #x WITH (TABLOCK) SELECT 1",                          # known limit: blocked even on a #temp table
    "SELECT * FROM dbo.Run WHERE Id = 1 OPTION (TABLE HINT (Run, TABLOCKX))",   # through OPTION
])
def test_lock_hints_in_other_places(sql):
    blocked(sql)


def test_lock_hint_word_as_a_quoted_column_is_fine():
    allowed("SELECT [RowLock], 'TABLOCKX' FROM #t")     # only a bare word counts as a hint


@pytest.mark.parametrize("sql", [
    "SELECT 1 OPTION (RECOMPILE)",
    "SELECT 1 OPTION (MAXDOP 1)",
    "SELECT 1 OPTION (MAXDOP 8, RECOMPILE)",
    "DECLARE @d date; SELECT 1 FROM #t WHERE d = @d OPTION (OPTIMIZE FOR (@d = '2026-01-01'))",
    "DECLARE @d date; SELECT 1 FROM #t WHERE d = @d OPTION (OPTIMIZE FOR UNKNOWN)",
    "SELECT 1 OPTION (HASH JOIN, FORCE ORDER, FAST 10)",
    "SELECT 1 OPTION (MERGE JOIN)",                                    # MERGE here is a join hint
    "SELECT 1 OPTION (LOOP JOIN, KEEPFIXED PLAN, MAXRECURSION 0)",
    "SELECT a.Id FROM #a a INNER MERGE JOIN #b b ON b.Id = a.Id",      # and here
    "SELECT a.Id FROM #a a INNER HASH JOIN #b b ON b.Id = a.Id",
])
def test_option_hints_on_the_allowlist(sql):
    allowed(sql)


@pytest.mark.parametrize("sql, expect", [
    ("SELECT 1 OPTION (QUERYTRACEON 9481)", "QUERYTRACEON"),               # trace flags
    ("SELECT 1 OPTION (USE HINT ('FORCE_LEGACY_CARDINALITY_ESTIMATION'))", "OPTION hint USE"),
    ("SELECT 1 OPTION (RECOMPILE, MAX_GRANT_PERCENT = 100)", "MAX_GRANT_PERCENT"),   # second hint in the list
    ("SELECT 1 OPTION (MAXDOP 0)", "MAXDOP"),                              # 0 = every core
    ("SELECT 1 OPTION (MAXDOP 64)", "MAXDOP"),
    ("SELECT 1 OPTION (MAXDOP @n)", "MAXDOP"),
    ("SELECT 1 OPTION RECOMPILE", "OPTION"),                               # no brackets
])
def test_other_option_hints_are_blocked(sql, expect):
    blocked(sql, expect)


# =============================================================================
# 9. The PROD scan rule
# =============================================================================

@pytest.mark.parametrize("sql", [
    "SELECT 1",                                                                         # no FROM at all
    "SELECT GETDATE(), @@SERVERNAME, DB_NAME()",
    "SELECT TOP 10 * FROM Run",                                                         # TOP
    "SELECT TOP (10) * FROM dbo.Run ORDER BY Id DESC",
    "SELECT DISTINCT TOP 10 ReportingDate FROM Run",                                    # TOP after DISTINCT
    "SELECT * FROM Run WHERE Id = 1",                                                   # WHERE
    "SELECT * FROM Run ORDER BY Id OFFSET 0 ROWS FETCH NEXT 10 ROWS ONLY",              # OFFSET ... FETCH
    "SELECT * FROM #t",                                                                 # #temp only
    "DECLARE @t TABLE (Id int); SELECT * FROM @t",                                      # @table only
    "SELECT * FROM #a a JOIN #b b ON b.Id = a.Id",
    "WITH c AS (SELECT Id FROM Run WHERE Id < 10) SELECT * FROM c",                     # reads only a CTE
    "WITH c AS (SELECT Id FROM Run WHERE Id < 10), d AS (SELECT Id FROM c) SELECT * FROM d JOIN c ON c.Id = d.Id",
    "SELECT * FROM sys.objects",                                                        # catalog views
    "SELECT * FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t",
    "SELECT * FROM INFORMATION_SCHEMA.COLUMNS",
    "SELECT * FROM [HDSRouting-V2].sys.indexes",
    "SELECT * FROM msdb.INFORMATION_SCHEMA.TABLES",
    "SELECT x.a FROM (SELECT TOP 5 Id a FROM Run) x",                                   # reads only a subquery
    "SELECT x.d, COUNT(*) FROM (SELECT ReportingDate d FROM Run WHERE Id > 5) x GROUP BY x.d",
    "SELECT * FROM STRING_SPLIT('a,b', ',')",                                           # reads only a function
    "SELECT * FROM (VALUES (1), (2)) v (n)",                                            # a VALUES list
    "SELECT * FROM #t t JOIN Run r ON r.Id = t.Id WHERE r.Id > 5",                      # mixed, with WHERE
    "SELECT * FROM Run r WHERE EXISTS (SELECT 1 FROM RunDrop rd WHERE rd.RunId = r.Id)",   # both levels have WHERE
    "SELECT TOP (5) r.Id FROM Run r CROSS APPLY (SELECT TOP 1 rd.Id FROM RunDrop rd WHERE rd.RunId = r.Id ORDER BY rd.Id) x",
    "SELECT Id FROM Run WHERE Id = 1 UNION ALL SELECT Id FROM Run WHERE Id = 2",        # each side of a UNION
    "SELECT r.Id INTO #x FROM Run r WHERE r.Id < 10",                                   # SELECT INTO
    "INSERT INTO #x SELECT TOP 100 Id FROM Run",                                        # INSERT ... SELECT
    "UPDATE x SET a = 1 FROM #x x JOIN Run r ON r.Id = x.Id WHERE r.Id > 5",            # an UPDATE's own FROM, with WHERE
    "UPDATE TOP (10) x SET a = 1 FROM #x x JOIN Run r ON r.Id = x.Id",                  # or with TOP
    "DELETE x FROM #x x JOIN #y y ON y.Id = x.Id",                                      # reads only #temp tables
    "IF EXISTS (SELECT 1 FROM Run WHERE Id = 1) SELECT 1",
    "SELECT * FROM Run WHERE 1 = 1",                                                    # known limit: any WHERE passes
    "SELECT TOP 1 COUNT(*) FROM Run",                                                   # known limit: TOP over a full count
])
def test_prod_constrained_selects_are_allowed(sql):
    allowed(sql, "prod")


@pytest.mark.parametrize("sql, reads", [
    ("SELECT * FROM Run", "Run"),                                                       # the plain full scan
    ("SELECT COUNT(*) FROM dbo.Run", "dbo.Run"),
    ("SELECT * FROM [Run]", "Run"),
    ("SELECT * FROM [HDSRouting-V2].dbo.Run", "[HDSRouting-V2].dbo.Run"),
    ("SELECT * FROM Run WITH (NOLOCK)", "Run"),                                         # a hint is not a filter
    ("SELECT * FROM Run (NOLOCK)", "Run"),                                              # old-style hint is not a function
    ("SELECT * FROM Run ORDER BY Id", "Run"),
    ("SELECT ReportingDate, COUNT(*) FROM Run GROUP BY ReportingDate HAVING COUNT(*) > 1", "Run"),   # HAVING is not WHERE
    ("SELECT * FROM Run ORDER BY Id OFFSET 10 ROWS", "Run"),                            # OFFSET with no FETCH
    ("SELECT * FROM Run r JOIN RunDrop rd ON rd.RunId = r.Id", "Run"),                  # a join is not a filter
    ("SELECT * FROM #t t JOIN Run r ON r.Id = t.Id", "Run"),                            # mixed: the real table counts
    ("SELECT * FROM #t t, Run r", "Run"),                                               # comma join
    ("SELECT * FROM #t t CROSS APPLY Run r", "Run"),
    ("SELECT * FROM Run r WHERE r.Id IN (SELECT RunId FROM RunDrop)", "RunDrop"),       # the subquery needs its own
    ("SELECT x.c FROM (SELECT COUNT(*) c FROM RunDrop) x", "RunDrop"),                  # derived table
    ("SELECT (SELECT 1 FROM #t WHERE 1 = 1) FROM Run", "Run"),                          # a subquery's WHERE doesn't count
    ("SELECT r.Id, (SELECT COUNT(*) FROM RunDrop) FROM Run r WHERE r.Id = 1", "RunDrop"),
    ("WITH c AS (SELECT * FROM Run) SELECT * FROM c WHERE Id = 1", "Run"),              # the CTE body needs its own
    ("SELECT Id FROM Run WHERE Id = 1 UNION ALL SELECT Id FROM RunDrop", "RunDrop"),    # second side of a UNION
    ("SELECT * INTO #x FROM Run", "Run"),                                               # SELECT INTO
    ("INSERT INTO #x SELECT Id FROM Run", "Run"),                                       # INSERT ... SELECT
    ("DECLARE @n int = (SELECT COUNT(*) FROM Run)", "Run"),                             # in a DECLARE
    ("DECLARE @n int; SET @n = (SELECT COUNT(*) FROM Run)", "Run"),                     # in a SET
    ("DECLARE @n int; SELECT @n = COUNT(*) FROM Run", "Run"),                           # SELECT @var
    ("IF EXISTS (SELECT 1 FROM Run) SELECT 1", "Run"),                                  # in an IF condition
    ("UPDATE x SET a = (SELECT MAX(Id) FROM Run) FROM #x x", "Run"),                    # in an UPDATE's SET
    ("UPDATE x SET a = 1 FROM #x x JOIN Run r ON r.Id = x.Id", "Run"),                  # an UPDATE's own FROM reads too
    ("DELETE x FROM #x x JOIN Run r ON r.Id = x.Id", "Run"),                            # and a DELETE's
    ("SELECT * FROM sysobjects", "sysobjects"),                                         # not in the sys schema
    ("SELECT * FROM cte_like_name", "cte_like_name"),                                   # not a CTE of this statement
    ("WITH c AS (SELECT 1 a) SELECT * FROM c; SELECT * FROM c", "c"),                   # the CTE is gone after its statement
])
def test_prod_unconstrained_selects_are_blocked(sql, reads):
    v = blocked(sql, f"reads {reads} with no TOP or WHERE", "prod")
    assert "on prod" in v.reason


@pytest.mark.parametrize("server", ["prod", "PROD", " Prod "])
def test_prod_key_is_matched_loosely(server):
    blocked("SELECT * FROM Run", "on prod", server)


@pytest.mark.parametrize("sql", [
    "SELECT * FROM cln.ArctechRun",                                     # the same shapes are fine on the DWH
    "SELECT COUNT(*) FROM raw.ArctechRunDrop",
    "SELECT * FROM cln.ArctechRun r JOIN cln.ArctechRunDrop rd ON rd.RunId = r.Id",
])
def test_scan_rule_is_not_applied_to_dwh(sql):
    allowed(sql, "dwh")


def test_other_rules_still_apply_on_prod():
    blocked("UPDATE dbo.Run SET Notes = '' WHERE Id = 1", "UPDATE dbo.Run", "prod")


# =============================================================================
# 10. False-positive traps: normal analytic SQL must get through
# =============================================================================

@pytest.mark.parametrize("sql", [
    # column names that contain a blocked word
    "SELECT r.UpdatedDt, r.CreatedDt, r.ExecutedDt, r.DeletedFlag, r.InsertedBy, r.DropNumber FROM #t r",
    "SELECT r.MergeKey, r.GrantAmount, r.BackupDriverId, r.UseByDate, r.KillDate FROM #t r",
    "SELECT r.[Update], r.[Delete], r.[Exec], r.[Use], r.[Open], r.[Close], r.[Key] FROM #t r",
    "SELECT r.Id Updates, r.Round Deletes, r.Notes Executes FROM #t r",                 # aliases
    "SELECT * FROM rpt.Updates u WHERE u.Kind = 'insert'",                              # a table called Updates
    # string literals that contain a blocked word
    "SELECT 'please delete, drop and exec; -- or truncate' Note",
    "SELECT * FROM #t d WHERE d.Status IN ('deleted', 'cancelled-client', 'cancelled-hds')",
    "SELECT * FROM #t WHERE Notes LIKE '%exec%' OR Notes LIKE '%[_]drop%'",
    "SELECT * FROM #t WHERE Type = 'automatic-fail-code' AND Source NOT IN ('tracking-link')",
    "PRINT 'GO'",
    "SELECT 'BEGIN TRAN; UPDATE Run SET x = 1; COMMIT' Script",
    # quoted aliases with odd characters
    "SELECT COUNT(*) [# Boxes], SUM(a) [Insert Count], MAX(b) [Update/Delete] FROM #t",
    "UPDATE #t SET a = 1 FROM #t JOIN (SELECT 1 [# Boxes]) x ON 1 = 1",
    # CTEs
    "WITH runs AS (SELECT r.Id FROM cln.ArctechRun r WHERE r.Id > 0), drops AS (SELECT rd.RunId FROM cln.ArctechRunDrop rd "
    "JOIN runs ON runs.Id = rd.RunId) SELECT COUNT(*) FROM drops",
    # window functions
    "SELECT r.Id, ROW_NUMBER() OVER (PARTITION BY r.RoutingGroupId ORDER BY r.ReportingDate DESC) rn FROM #t r",
    "SELECT SUM(a) OVER (ORDER BY d ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM #t",
    "SELECT LAG(a, 1, 0) OVER (ORDER BY d), LEAD(a) OVER (ORDER BY d) FROM #t",
    # APPLY, PIVOT, UNPIVOT
    "SELECT r.Id, x.Last FROM #r r CROSS APPLY (SELECT MAX(rd.CompletedDt) Last FROM #rd rd WHERE rd.RunId = r.Id) x",
    "SELECT r.Id, s.value FROM #r r OUTER APPLY STRING_SPLIT(r.Notes, ',') s",
    "SELECT * FROM (SELECT State, Status, Id FROM #t) s PIVOT (COUNT(Id) FOR Status IN ([active], [deleted])) p",
    "SELECT u.Col, u.Val FROM #t UNPIVOT (Val FOR Col IN (a, b, c)) u",
    # subqueries
    "SELECT * FROM #t t WHERE t.Id IN (SELECT MAX(f.Id) FROM #f f GROUP BY f.DeliveryId, f.RunId)",
    "SELECT (SELECT COUNT(*) FROM #rd rd WHERE rd.RunId = r.Id) Drops FROM #r r",
    "SELECT * FROM #t t WHERE NOT EXISTS (SELECT 1 FROM #u u WHERE u.Id = t.Id) AND t.a > ALL (SELECT a FROM #v)",
    # CASE, IIF and friends
    "SELECT CASE WHEN rz.Name LIKE 'QLD-FNQ%' THEN 'QLD-FNQ' ELSE rg.Name END RoutingGroup FROM #rz rz JOIN #rg rg ON 1 = 1",
    "SELECT COUNT(DISTINCT IIF(rd.Status <> 'deleted' AND rd.IsDelivered = 1 AND COALESCE(rd.IsFailed, 0) <> 1, rd.Id, NULL)) FROM #rd rd",
    "SELECT CASE WHEN a = 1 THEN CASE WHEN b = 2 THEN 'x' ELSE 'y' END ELSE 'z' END FROM #t",
    "SELECT IIF(a IS DISTINCT FROM b, 1, 0) Changed FROM #t WHERE a IS NOT DISTINCT FROM b",
    # functions whose names are reserved words, and other everyday syntax
    "SELECT LEFT(Name, 3), RIGHT(Name, 2), COALESCE(a, b), NULLIF(a, 0), CONVERT(date, d), TRY_CONVERT(int, s) FROM #t",
    "SELECT CAST(a AS decimal(18, 2)), TRY_CAST(b AS int), a % 2, a & 1, ~a, a ^ b, -a FROM #t WHERE a != b AND a <> 1 AND a >= 0",
    "SELECT rd.CompletedDt AT TIME ZONE 'UTC' AT TIME ZONE rg.WindowsTimezone FROM #rd rd JOIN #rg rg ON 1 = 1",
    "SELECT STRING_AGG(Name, ', ') WITHIN GROUP (ORDER BY Name) FROM #t",
    "SELECT a, b, COUNT(*) FROM #t GROUP BY GROUPING SETS ((a, b), (a), ())",
    "SELECT DATEADD(WEEK, DATEDIFF(WEEK, 0, GETDATE()) - 1, 0), DATEADD(WEEK, DATEDIFF(WEEK, 0, GETDATE()), 0) - 1",
    "SELECT geography::Point(-33.8, 151.2, 4326).STDistance(g) FROM #t",
    "SELECT @@ROWCOUNT, @@VERSION, @@SPID, SUSER_SNAME(), OBJECT_ID('tempdb..#t')",
    "SELECT Offset, [Rows], Next FROM #t",                                              # non-reserved words as columns
    # XML and JSON
    "SELECT STUFF((SELECT ',' + Name FROM #t FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 1, '')",
    "SELECT * FROM #t FOR JSON PATH, WITHOUT_ARRAY_WRAPPER",
    "DECLARE @j nvarchar(max) = N'[]'; SELECT j.a FROM OPENJSON(@j) WITH (a int '$.a', b nvarchar(10) '$.b') j",
    "DECLARE @x xml = '<a/>'; SELECT n.c.value('@id', 'int') FROM @x.nodes('/a') n (c)",
    # temporal tables
    "SELECT * FROM billing.MySqlRate FOR SYSTEM_TIME AS OF '2026-11-01' r WHERE r.Id = 1",
    "SELECT * FROM billing.MySqlRate FOR SYSTEM_TIME ALL",
    # comments in the usual places
    "/* header */ SELECT 1 -- trailing\n",
    "-- first line\nSELECT 1\n-- last line, no newline",
])
def test_normal_analytic_sql_is_allowed(sql):
    allowed(sql)


def test_a_realistic_report_query_is_allowed_on_prod():
    # Written to the house style: leading commas, Delivery first, every filter in the WHERE.
    allowed("""
        SELECT
              COALESCE(c.ParentId, c.Id) ClientId
            , CASE WHEN rz.Name LIKE 'QLD-FNQ%' THEN 'QLD-FNQ' ELSE rg.Name END RoutingGroup
            , COUNT(DISTINCT IIF(rd.Status <> 'deleted', rd.Id, NULL)) TotalDrops
            , COUNT(DISTINCT IIF(rd.IsFailed = 1, d.Id, NULL)) Failed
        FROM Delivery d
        LEFT JOIN RunDrop rd           ON rd.Id = d.CurrentRunDropId
        LEFT JOIN Run r                ON r.Id = rd.RunId
        LEFT JOIN RoutingGroup rg      ON rg.Id = r.RoutingGroupId
        LEFT JOIN Client c             ON c.Id = d.ClientId
        LEFT JOIN [User] drv           ON drv.Id = r.DriverId
        LEFT JOIN Run_Billing rb       ON rb.RunId = r.Id
        LEFT JOIN Zone z               ON z.Id = rb.BillingZoneId
        LEFT JOIN RoutingZone rz       ON rz.Id = z.RoutingZoneId
        WHERE d.Status = 'active'
        AND rd.Status <> 'deleted'
        AND CAST(r.ReportingDate AS DATE) = CAST(GETDATE() AS DATE)
        AND (rd.IsDelivered <> 1 OR rd.IsFailed = 1)
        GROUP BY
              COALESCE(c.ParentId, c.Id)
            , CASE WHEN rz.Name LIKE 'QLD-FNQ%' THEN 'QLD-FNQ' ELSE rg.Name END
        ORDER BY
              ClientId
            , RoutingGroup
    """, "prod")


def test_the_difot_error_pattern_is_allowed_on_prod():
    # MAX(Id) per (DeliveryId, RunId) in a joined subquery, then filters after the join.
    allowed("""
        SELECT rde.Id, rde.ErrorCategory
        FROM RunDrop_Error rde
        JOIN (
            SELECT MAX(f.Id) Id
            FROM RunDrop_Error f
            LEFT JOIN Delivery ed ON ed.Id = f.DeliveryId
            WHERE f.Type = 'error'
            AND (f.DeliveryId IS NULL OR (ed.Status <> 'deleted' AND ed.Status <> 'cancelled-client'))
            GROUP BY f.DeliveryId, f.RunId
        ) xrde ON xrde.Id = rde.Id
        WHERE rde.ErrorCategory NOT IN ('Temperature check not completed')
        AND rde.Source NOT IN ('tracking-link')
    """, "prod")


# =============================================================================
# 11. Linked servers: four-part names
# =============================================================================
# A four-part name is allowed to READ through a linked server on the origin
# server's allowlist. PROD, DWH, SANDBOX and SANDBOX_DWH are the policies at the
# top of this file.

@pytest.mark.parametrize("server, sql, linked, touches_prod", [
    (DWH, "SELECT TOP 10 * FROM PROD.[HDSRouting-V2].dbo.Run", ["PROD"], True),                          # the DWH's link to PROD
    (DWH, "SELECT r.Id FROM [PROD].[HDSRouting-V2].[dbo].[Run] r WHERE r.Id = 1", ["PROD"], True),       # every part quoted
    (DWH, "SELECT r.Id FROM prod.[HDSRouting-V2].dbo.Run r WHERE r.Id = 1", ["PROD"], True),             # names match in any letter case
    (DWH, "SELECT r.Id FROM PROD.[HDSRouting-V2]..Run r WHERE r.Id = 1", ["PROD"], True),                # schema left out
    (DWH, "SELECT c.Id FROM cln.ArctechRun c JOIN PROD.[HDSRouting-V2].dbo.Run r ON r.Id = c.Id WHERE c.Id = 1",
     ["PROD"], True),                                                                                    # joined to a local table
    (DWH, "INSERT INTO #stage SELECT r.Id FROM PROD.[HDSRouting-V2].dbo.Run r WHERE r.Id < 10", ["PROD"], True),   # staged into #temp
    (DWH, "SELECT * FROM PROD.[HDSRouting-V2].sys.objects", ["PROD"], True),                             # catalog views need no WHERE
    (DWH, "UPDATE x SET a = r.Round FROM #x x JOIN PROD.[HDSRouting-V2].dbo.Run r ON r.Id = x.Id WHERE x.Id < 10",
     ["PROD"], True),                                                                                    # read in an UPDATE of #temp
    (DWH, "SELECT * FROM cln.ArctechRun", [], False),                                                    # no link used: not PROD
    (SANDBOX, "SELECT TOP 5 * FROM [172.31.1.12].[HDSRouting-V2].dbo.Run", ["172.31.1.12"], True),       # sandbox -> live PROD
    (SANDBOX, "SELECT * FROM [172.31.1.247].[HDSDWH-Sandbox].rpt.EquipmentCurrent", ["172.31.1.247"], False),   # sandbox -> sandbox DWH
    (SANDBOX, "SELECT a.Id FROM [172.31.1.247].[HDSDWH-Sandbox].cln.ArctechRun a "
              "JOIN [172.31.1.12].[HDSRouting-V2].dbo.Run r ON r.Id = a.Id WHERE a.Id = 1",
     ["172.31.1.247", "172.31.1.12"], True),                                                             # both, in the order met
    (SANDBOX_DWH, "SELECT * FROM [172.31.1.152].[HDSRouting-SandBox].dbo.Run", ["172.31.1.152"], False), # sandbox DWH -> sandbox
    (PROD, "SELECT * FROM [172.31.1.100].HDSDWH.rpt.EquipmentCurrent", ["172.31.1.100"], True),          # prod -> DWH: no WHERE needed there
])
def test_four_part_reads_through_an_allowed_link(server, sql, linked, touches_prod):
    v = allowed(sql, server)
    assert v.linked_servers == linked
    assert v.touches_prod is touches_prod


@pytest.mark.parametrize("server", [PROD, DWH, SANDBOX, SANDBOX_DWH, "prod", "dwh"])
def test_the_decommissioned_server_is_refused_everywhere(server):
    blocked("SELECT TOP 1 * FROM [172.31.1.87].[HDSRouting-V2].dbo.Run", "", server)                 # four-part
    blocked("SELECT * FROM OPENQUERY([172.31.1.87], 'SELECT TOP 1 * FROM dbo.Run')", "", server)     # OPENQUERY
    if isinstance(server, Policy):
        blocked("SELECT TOP 1 * FROM [172.31.1.87].[HDSRouting-V2].dbo.Run", "never list", server)


def test_the_never_list_beats_the_allowlist():
    # Even if config.toml were edited to allow it (config.py refuses to load that; this is the second lock).
    wrong = Policy("prod", ("172.31.1.100", "172.31.1.87"), PROD_LINKS, NEVER_LINKS)
    blocked("SELECT TOP 1 * FROM [172.31.1.87].[HDSRouting-V2].dbo.Run", "never list", wrong)
    blocked("SELECT * FROM OPENQUERY([172.31.1.87], 'SELECT 1')", "never list", wrong)


@pytest.mark.parametrize("server, sql, expect", [
    (DWH, "SELECT TOP 1 * FROM [172.31.1.12].[HDSRouting-V2].dbo.Run", "allowed: PROD"),                 # right server, wrong name for the DWH
    (DWH, "SELECT TOP 1 * FROM LNK.db.dbo.t", "LNK is not a linked server that 'dwh' may read through"), # unknown link
    (SANDBOX_DWH, "SELECT TOP 1 * FROM PROD.[HDSRouting-V2].dbo.Run", "allowed: [172.31.1.152]"),        # PROD isn't on this one's list
    (PROD, "SELECT TOP 1 * FROM PROD.[HDSRouting-V2].dbo.Run", "allowed: [172.31.1.100]"),
    ("dwh", "SELECT TOP 1 * FROM PROD.[HDSRouting-V2].dbo.Run", "allowed: none"),                        # a bare key allows no links
    (DWH, "SELECT HDSDWH.cln.ArctechRun.Id FROM HDSDWH.cln.ArctechRun", "give the table an alias"),      # a four-part column
    (DWH, "SELECT PROD.[HDSRouting-V2].dbo.Run.Id FROM PROD.[HDSRouting-V2].dbo.Run WHERE 1 = 1", "too many parts"),   # five parts
    (DWH, "SELECT * FROM PROD.[HDSRouting-V2].dbo.fn_Something(1)", "followed by a bracket"),            # a function over there
    (DWH, "SELECT * FROM PROD.[HDSRouting-V2].dbo.Run (NOLOCK) WHERE Id = 1", "followed by a bracket"),  # an old-style hint
    # live PROD through a link gets the scan rule, whichever server the SQL is sent to
    (DWH, "SELECT * FROM PROD.[HDSRouting-V2].dbo.Run", "reads PROD.[HDSRouting-V2].dbo.Run with no TOP or WHERE"),
    (DWH, "SELECT COUNT(*) FROM [PROD].[HDSRouting-V2].dbo.RunDrop rd", "on live PROD (through linked server PROD)"),
    (SANDBOX, "SELECT * FROM [172.31.1.12].[HDSRouting-V2].dbo.Run", "on live PROD (through linked server [172.31.1.12])"),
    (DWH, "SELECT c.Id FROM cln.ArctechRun c JOIN PROD.[HDSRouting-V2].dbo.Run r ON r.Id = c.Id", "on live PROD"),   # a join is not a filter
    (DWH, "SELECT c.Id FROM cln.ArctechRun c WHERE c.Id IN (SELECT r.Id FROM PROD.[HDSRouting-V2].dbo.Run r)", "on live PROD"),  # subquery needs its own
    (DWH, "SELECT r.Id INTO #stage FROM PROD.[HDSRouting-V2].dbo.Run r", "on live PROD"),                # SELECT INTO
    (DWH, "INSERT INTO #stage SELECT r.Id FROM PROD.[HDSRouting-V2].dbo.Run r", "on live PROD"),         # INSERT ... SELECT
    (DWH, "UPDATE x SET a = r.Round FROM #x x JOIN PROD.[HDSRouting-V2].dbo.Run r ON r.Id = x.Id", "the UPDATE on line 1 reads"),   # UPDATE's own FROM
    (DWH, "DELETE x FROM #x x JOIN PROD.[HDSRouting-V2].dbo.Run r ON r.Id = x.Id", "the DELETE on line 1 reads"),
    # writes through a link: never
    (DWH, "INSERT INTO PROD.[HDSRouting-V2].dbo.Run (Id) VALUES (1)", "INSERT into PROD.[HDSRouting-V2].dbo.Run"),
    (DWH, "UPDATE PROD.[HDSRouting-V2].dbo.Run SET Notes = '' WHERE Id = 1", "UPDATE PROD.[HDSRouting-V2].dbo.Run"),
    (DWH, "UPDATE r SET Notes = '' FROM PROD.[HDSRouting-V2].dbo.Run r WHERE r.Id = 1", "alias for PROD.[HDSRouting-V2].dbo.Run"),
    (DWH, "DELETE FROM PROD.[HDSRouting-V2].dbo.Run WHERE Id = 1", "DELETE PROD.[HDSRouting-V2].dbo.Run"),
    (DWH, "DELETE r FROM PROD.[HDSRouting-V2].dbo.Run r WHERE r.Id = 1", "alias for PROD.[HDSRouting-V2].dbo.Run"),
    (DWH, "SELECT * INTO PROD.[HDSRouting-V2].dbo.Copy FROM #x", "INTO PROD.[HDSRouting-V2].dbo.Copy"),
    (DWH, "TRUNCATE TABLE PROD.[HDSRouting-V2].dbo.Run", "TRUNCATE TABLE"),
    (DWH, "DROP TABLE PROD.[HDSRouting-V2].dbo.Run", "DROP TABLE"),
    (SANDBOX, "INSERT INTO [172.31.1.247].[HDSDWH-Sandbox].dbo.t VALUES (1)", "INSERT into"),            # nor to the sandbox DWH
    # the other ways to another server stay closed, allowlist or not
    (DWH, "EXEC ('SELECT 1') AT [PROD]", "EXEC is blocked"),
    (DWH, "EXEC PROD.[HDSRouting-V2].dbo.SomeProc", "EXEC is blocked"),
    (DWH, "EXECUTE [PROD].[HDSRouting-V2].sys.sp_executesql N'SELECT 1'", "EXECUTE is blocked"),
    (DWH, "SELECT * FROM OPENROWSET('MSOLEDBSQL', 'Server=172.31.1.12;', 'SELECT 1')", "OPENROWSET"),
    (DWH, "SELECT * FROM OPENDATASOURCE('MSOLEDBSQL', 'Server=172.31.1.12').[HDSRouting-V2].dbo.Run", "OPENDATASOURCE"),
])
def test_four_part_names_that_are_refused(server, sql, expect):
    blocked(sql, expect, server)


# =============================================================================
# 12. Linked servers: OPENQUERY
# =============================================================================
# The string inside OPENQUERY is what the far server runs, so it goes through
# the guard again: one SELECT, optionally after SET options, nothing else.

@pytest.mark.parametrize("server, sql, touches_prod", [
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 10 Id FROM dbo.Run')", True),                    # the simplest
    (DWH, "SELECT q.Id FROM OPENQUERY(PROD, 'SELECT r.Id FROM dbo.Run r WHERE r.Id = 1') q WHERE q.Id > 0", True),   # bare name, alias
    (DWH, "SELECT q.Id FROM OPENQUERY([PROD], N'SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED; SET NOCOUNT ON; "
          "SELECT r.Id FROM dbo.Run r WITH (FORCESEEK) WHERE r.ReportingDate = ''2026-11-25''') q", True),   # the ETL's pattern
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT d.Id FROM dbo.Delivery d WHERE d.Status = ''active'' "
          "AND d.CustomerFullName = ''O''''Brien''')", True),                                            # quotes doubled, then doubled again
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 ''DROP TABLE dbo.Run; --'' Note FROM dbo.Run')", True),    # a keyword in an inner string
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 ''a'''' ; DROP TABLE dbo.Run --'' x FROM dbo.Run')", True),  # still one inner string
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'WITH c AS (SELECT Id FROM dbo.Run WHERE Id < 10) SELECT * FROM c')", True),   # CTE inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'\n-- header\nSELECT TOP 1 Id\nFROM dbo.Run\n')", True),    # lines and comments inside
    (DWH, "SELECT * INTO #stage FROM OPENQUERY([PROD], N'SELECT TOP 5 * FROM dbo.Run')", True),          # staged into #temp, outside
    (DWH, "INSERT INTO #stage SELECT q.Id FROM OPENQUERY([PROD], N'SELECT TOP 5 Id FROM dbo.Run') q", True),
    (DWH, "UPDATE x SET a = q.a FROM #x x JOIN OPENQUERY([PROD], N'SELECT TOP 5 Id, 1 a FROM dbo.Run') q ON q.Id = x.Id", True),
    (SANDBOX, "SELECT * FROM OPENQUERY([172.31.1.12], N'SELECT TOP 1 * FROM dbo.Run')", True),           # sandbox -> live PROD
    (SANDBOX, "SELECT * FROM OPENQUERY([172.31.1.247], N'SELECT * FROM rpt.EquipmentCurrent')", False),  # sandbox DWH: no scan rule
    (SANDBOX_DWH, "SELECT * FROM OPENQUERY([172.31.1.152], N'SELECT * FROM dbo.Run')", False),           # the sandbox: no scan rule
    (PROD, "SELECT * FROM OPENQUERY([172.31.1.100], N'SELECT * FROM rpt.EquipmentCurrent')", True),      # prod -> DWH: no WHERE needed inside
])
def test_openquery_reads_through_an_allowed_link(server, sql, touches_prod):
    v = allowed(sql, server)
    assert len(v.linked_servers) == 1
    assert v.touches_prod is touches_prod


@pytest.mark.parametrize("server, sql, expect", [
    # the inner string is checked as SQL
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'DELETE FROM dbo.Run')", "DELETE dbo.Run"),                  # a write inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT 1; DELETE FROM dbo.Run WHERE Id = 1')", "DELETE dbo.Run"),   # after a SELECT
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'UPDATE dbo.Run SET Notes = '''' OUTPUT inserted.Id WHERE Id = 1')", "UPDATE dbo.Run"),
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 ''a''; DROP TABLE dbo.Run -- '' x')", "DROP TABLE dbo.Run"),   # the inner string ends early
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'EXEC sp_who')", "EXEC is blocked"),                         # EXEC inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'sp_who')", "would run a stored procedure"),                 # bare procedure name inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 * FROM dbo.Run WITH (TABLOCKX)')", "TABLOCKX"),    # lock hint inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SET LOCK_TIMEOUT 0; SELECT 1')", "SET LOCK_TIMEOUT"),       # SET option not on the list
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT 1\nGO\nSELECT 2')", "one batch at a time"),          # GO inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT ''abc')", "never closed"),                           # inner string left open
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'')", "query string is empty"),                              # nothing inside
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'-- nothing here')", "query string is empty"),
    # the inner shape: one SELECT, optionally after SET options
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 Id INTO #x FROM dbo.Run')", "must be one SELECT"),     # a #temp table over there
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'CREATE TABLE #x (a int)')", "must be one SELECT"),
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'INSERT INTO #x VALUES (1)')", "must be one SELECT"),
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT 1; SELECT 2')", "must be one SELECT"),               # two result sets
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'DECLARE @a int = 1; SELECT @a')", "must be one SELECT"),    # scripting
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'IF 1 = 1 SELECT 1')", "must be one SELECT"),
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SET NOCOUNT ON')", "must be one SELECT"),                   # SET with no SELECT
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT 1; SET NOCOUNT ON')", "must be one SELECT"),         # SET after the SELECT
    # the PROD scan rule applies inside when the far server is live PROD
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT * FROM dbo.Run')", "reads dbo.Run with no TOP or WHERE"),
    (DWH, "SELECT TOP 5 * FROM OPENQUERY([PROD], N'SELECT * FROM dbo.Run') q WHERE q.Id = 1", "on prod"),   # a TOP outside doesn't help
    (SANDBOX, "SELECT * FROM OPENQUERY([172.31.1.12], N'SELECT COUNT(*) FROM dbo.Run')", "inside the OPENQUERY to [172.31.1.12]"),
    # no hopping on from the far server
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT * FROM OPENQUERY([172.31.1.100], ''SELECT 1'')')", "can't go on to another linked server"),
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 * FROM [172.31.1.100].HDSDWH.dbo.t')", "can't go on to another linked server"),
    # the server must be on the allowlist
    (DWH, "SELECT * FROM OPENQUERY(LNK, 'SELECT 1')", "LNK is not a linked server that 'dwh' may read through (allowed: PROD, BILLINGMYSQL)"),
    (DWH, "SELECT * FROM OPENQUERY([172.31.1.12], 'SELECT 1')", "allowed: PROD, BILLINGMYSQL"),
    (SANDBOX, "SELECT * FROM OPENQUERY(BILLINGMYSQL, 'SELECT 1')", "BILLINGMYSQL is not a linked server that 'sandbox' may read"),   # DWH only
    (SANDBOX_DWH, "SELECT * FROM OPENQUERY([PROD], 'SELECT 1')", "allowed: [172.31.1.152]"),
    ("dwh", "SELECT * FROM OPENQUERY([PROD], 'SELECT 1')", "allowed: none"),
    # the guard must be able to read the query
    (DWH, "DECLARE @q nvarchar(100) = N'SELECT 1'; SELECT * FROM OPENQUERY([PROD], @q)", "plain string"),   # a variable
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT 1' + N'')", "plain string"),                         # an expression
    (DWH, "SELECT * FROM OPENQUERY([PROD])", "plain string"),                                            # no query
    (DWH, "SELECT * FROM OPENQUERY('PROD', 'SELECT 1')", "plain string"),                                # the server as a string
    (DWH, "SELECT OPENQUERY", "plain string"),                                                           # the bare word
    # no writing through it
    (DWH, "UPDATE q SET Notes = '' FROM OPENQUERY([PROD], N'SELECT TOP 1 * FROM dbo.Run') q", "alias for OPENQUERY"),
    (DWH, "DELETE q FROM OPENQUERY([PROD], N'SELECT TOP 1 * FROM dbo.Run') q", "alias for OPENQUERY"),
    (DWH, "DELETE FROM OPENQUERY([PROD], N'SELECT * FROM dbo.Run WHERE Id = 1')", "can't read the DELETE"),
    (DWH, "DELETE OPENQUERY([PROD], N'SELECT * FROM dbo.Run WHERE Id = 1')", "can't read the DELETE"),
    (DWH, "INSERT INTO OPENQUERY([PROD], N'SELECT Id FROM dbo.Run WHERE 1 = 0') VALUES (1)", "INSERT into"),
    (DWH, "INSERT OPENQUERY([PROD], N'SELECT Id FROM dbo.Run WHERE 1 = 0') VALUES (1)", "INSERT into"),
    (DWH, "UPDATE OPENQUERY([PROD], N'SELECT * FROM dbo.Run WHERE Id = 1') SET Notes = ''", "can't read the UPDATE"),
    (DWH, "SELECT 1 a INTO OPENQUERY([PROD], N'SELECT TOP 1 * FROM dbo.Run')", "INTO"),
])
def test_openquery_that_is_refused(server, sql, expect):
    v = blocked(sql, expect, server)
    assert "internal error" not in v.reason


# The billing MySQL, through BILLINGMYSQL on the DWH (MSDASQL + MySQL ODBC). The
# string is MySQL, so LIMIT and MySQL functions have to get through; it is not
# live PROD, so no scan rule. Anything MySQL reads differently from T-SQL is
# refused (comments, backslashes, #, backticks, [names]): see _check_mysql_text.
BILLING_READS = [
    "SELECT ClientId, DropCharge FROM new_schema.pnc_rate_store_drops LIMIT 5",            # LIMIT, not TOP
    "SELECT * FROM new_schema.pnc_contractors ORDER BY id DESC LIMIT 10 OFFSET 5",
    "SELECT COUNT(*) FROM new_schema.pnc_contractors",                                       # no WHERE needed
    "SELECT ClientId, COUNT(*) n FROM new_schema.pnc_rate_store_drops GROUP BY ClientId",
    "SELECT CONCAT(first_name, '' '', last_name) FROM new_schema.pnc_contractors LIMIT 5",   # MySQL function, inner quotes doubled
    "SELECT IFNULL(a, 0) FROM new_schema.t WHERE d >= NOW() - INTERVAL 7 DAY",
    "SELECT table_name, table_rows FROM information_schema.tables WHERE table_schema = ''new_schema''",
    "SELECT * FROM new_schema.t WHERE note LIKE ''%#1 -- /*! [x] `y`%''",                    # comment marks inside a string are text
    "SELECT * FROM new_schema.t WHERE a = ''it''''s'' AND b = \"say \"\"hi\"\"\" LIMIT 1",    # doubled quotes, both kinds
    "SELECT a\nFROM new_schema.t\nLIMIT 5",                                                  # lines are fine, comments aren't
]


@pytest.mark.parametrize("inner", BILLING_READS)
def test_billing_mysql_reads_are_allowed_on_dwh(inner):
    v = allowed(f"SELECT * FROM OPENQUERY(BILLINGMYSQL, '{inner}')", DWH)
    assert v.linked_servers == ["BILLINGMYSQL"]
    assert v.touches_prod is False


@pytest.mark.parametrize("inner, expect", [
    ("INSERT INTO new_schema.pnc_contractors (id) VALUES (1)", "INSERT into new_schema.pnc_contractors"),
    ("UPDATE new_schema.pnc_contractors SET name = ''x'' WHERE id = 1", "UPDATE new_schema.pnc_contractors"),
    ("DELETE FROM new_schema.pnc_contractors WHERE id = 1", "DELETE new_schema.pnc_contractors"),
    ("SELECT 1; DELETE FROM new_schema.pnc_contractors", "DELETE new_schema.pnc_contractors"),      # after a SELECT
    ("REPLACE INTO new_schema.pnc_contractors VALUES (1)", "BILLINGMYSQL"),                         # MySQL's upsert
    ("SELECT * FROM new_schema.pnc_contractors INTO OUTFILE ''/tmp/x''", "INTO OUTFILE"),          # a file on the MySQL host
    ("SELECT * FROM new_schema.pnc_contractors LIMIT 5 FOR UPDATE", "UPDATE"),                      # a locking read
    ("CALL new_schema.some_proc()", "BILLINGMYSQL"),
    ("SHOW TABLES", "can't tell what statement starts at 'SHOW'"),       # use information_schema.tables instead
    ("SELECT `id` FROM new_schema.pnc_contractors LIMIT 5", "backtick-quoted name on line 1"),     # backticks
    ("SELECT id FROM `new_schema`.`pnc_contractors` LIMIT 5", "backtick-quoted name"),
    ("SELECT * FROM new_schema.t LOCK IN SHARE MODE", "LOCK IN SHARE MODE"),                        # locking reads
    ("SELECT * FROM new_schema.t LIMIT 5 FOR SHARE", "FOR SHARE"),
    ("SELECT LOAD_FILE(''/etc/hosts'')", "LOAD_FILE"),                                              # a file, not a table
    # where MySQL reads the text differently from T-SQL, the guard would see a
    # comment or a string where MySQL sees code: each of these hides a write
    ("SELECT 1 /*! INTO OUTFILE ''/tmp/f'' */", "comment on line 1"),                    # MySQL runs /*! ... */
    ("SELECT 1 /*+ BKA(t) */ FROM new_schema.t", "comment"),                               # optimizer hint
    ("SELECT 1 /* /* */ INTO OUTFILE ''/tmp/f'' # */", "comment"),                         # MySQL comments don't nest
    ("SELECT 1 --1 INTO OUTFILE ''/tmp/f''\n", "comment"),                                  # --1 is minus minus one to MySQL
    ("SELECT 1 -- a note\nFROM new_schema.t", "comment"),                                   # even a harmless one
    ("SELECT 1\n# a note\nFROM new_schema.t", "# on line 2"),                               # MySQL's # comment
    ("SELECT ''x\\'' '' INTO OUTFILE ''/tmp/f'' -- ''", "backslash inside a string"),       # \' doesn't end a MySQL string
    ("SELECT * FROM new_schema.t WHERE a LIKE ''50\\%''", "backslash inside a string"),
    ("SELECT \"x\\\" \" FROM new_schema.t", "backslash inside a string"),                   # in a "..." string too
    ("SELECT \\N", "backslash on line 1"),                                                  # MySQL's NULL
    ("SELECT [x'' INTO OUTFILE ''/tmp/f'' ] FROM new_schema.t", "[bracketed] name"),        # [ ] quote nothing in MySQL
])
def test_billing_mysql_writes_and_backticks_are_refused(inner, expect):
    v = blocked(f"SELECT * FROM OPENQUERY(BILLINGMYSQL, '{inner}')", expect, DWH)
    assert v.reason.startswith("blocked: inside the OPENQUERY to BILLINGMYSQL")
    assert "internal error" not in v.reason


def test_the_mysql_rules_apply_only_to_mysql_links():
    # The same comment is fine in a T-SQL string to PROD: SQL Server doesn't run /*! ... */.
    allowed("SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 Id /*! note */ FROM dbo.Run -- note')", DWH)
    # And a Policy that doesn't list BILLINGMYSQL as MySQL doesn't apply them.
    plain = Policy("dwh", ("BILLINGMYSQL",), PROD_LINKS, NEVER_LINKS)
    allowed("SELECT * FROM OPENQUERY(BILLINGMYSQL, 'SELECT 1 -- note')", plain)


def test_openquery_reason_says_where_the_problem_is():
    v = blocked("SELECT 1;\nSELECT * FROM OPENQUERY([PROD], N'SELECT * FROM dbo.Run')", "", DWH)
    assert v.reason.startswith("blocked: inside the OPENQUERY to PROD on line 2")
    assert v.linked_servers == ["PROD"] and v.touches_prod      # still reported on a blocked Verdict


# =============================================================================
# 13. touches_prod, for the PROD confirmation box
# =============================================================================

@pytest.mark.parametrize("server, sql, touches_prod", [
    ("prod", "SELECT 1", True),                                                                  # sent to prod: always
    (PROD, "SELECT * FROM #t", True),
    ("dwh", "SELECT 1", False),                                                                  # sent to the DWH, no link used
    (DWH, "SELECT * FROM cln.ArctechRun", False),
    (DWH, "SELECT TOP 1 * FROM PROD.[HDSRouting-V2].dbo.Run", True),                             # DWH -> PROD, four-part
    (DWH, "SELECT * FROM OPENQUERY([PROD], N'SELECT TOP 1 * FROM dbo.Run')", True),              # DWH -> PROD, OPENQUERY
    (SANDBOX, "SELECT * FROM dbo.Run", False),                                                   # the sandbox itself
    (SANDBOX, "SELECT TOP 1 * FROM [172.31.1.12].[HDSRouting-V2].dbo.Run", True),                # sandbox -> live PROD
    (SANDBOX, "SELECT * FROM [172.31.1.247].[HDSDWH-Sandbox].cln.ArctechRun", False),            # sandbox -> sandbox DWH
    (SANDBOX_DWH, "SELECT * FROM [172.31.1.152].[HDSRouting-SandBox].dbo.Run", False),           # sandbox DWH -> sandbox
])
def test_touches_prod(server, sql, touches_prod):
    assert allowed(sql, server).touches_prod is touches_prod


def test_touches_prod_is_set_on_a_blocked_verdict_too():
    assert check("DELETE FROM dbo.Run", "prod").touches_prod is True
    assert check("DELETE FROM dbo.Run", "dwh").touches_prod is False
