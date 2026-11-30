"""Opens connections and checks the login is really read-only."""
import pyodbc

from .config import Server, get_password

LOGIN_TIMEOUT_S = 15
QUERY_TIMEOUT_S = 120


def _quote_odbc(value: str) -> str:
    # Wrap ODBC values in {} so a ; or = in a password can't break the string.
    return "{" + value.replace("}", "}}") + "}"


def connect(server: Server, database: str | None = None) -> pyodbc.Connection:
    db = database or server.default_database
    conn_str = ";".join([
        "DRIVER={ODBC Driver 18 for SQL Server}",
        f"SERVER={server.host},{server.port}",
        f"DATABASE={_quote_odbc(db)}",
        f"UID={_quote_odbc(server.login)}",
        f"PWD={_quote_odbc(get_password(server))}",
        f"Encrypt={'yes' if server.encrypt else 'no'}",
        f"TrustServerCertificate={'yes' if server.trust_server_certificate else 'no'}",
        "ApplicationIntent=ReadOnly",
        "APP=CGRem",  # shows as program_name in sys.dm_exec_sessions
    ])
    conn = pyodbc.connect(conn_str, timeout=LOGIN_TIMEOUT_S, autocommit=False)
    conn.timeout = QUERY_TIMEOUT_S
    return conn


# One row: who we are and what this login can do in the current database.
# Any 1 in the write columns means the login is NOT read-only.
PERMISSION_CHECK_SQL = """
SELECT
      @@SERVERNAME ServerName
    , DB_NAME() DatabaseName
    , SUSER_SNAME() LoginName
    , USER_NAME() UserName
    , IS_SRVROLEMEMBER('sysadmin') IsSysadmin
    , HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER') HasControlServer
    , IS_ROLEMEMBER('db_owner') IsDbOwner
    , IS_ROLEMEMBER('db_datawriter') IsDbDataWriter
    , IS_ROLEMEMBER('db_ddladmin') IsDbDdlAdmin
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'INSERT') CanInsert
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'UPDATE') CanUpdate
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'DELETE') CanDelete
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'EXECUTE') CanExecute
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER') CanAlter
    , IS_ROLEMEMBER('db_datareader') IsDbDataReader
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'SELECT') CanSelect
    , HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION') CanViewDefinition
"""

WRITE_FLAGS = (
    "IsSysadmin", "HasControlServer", "IsDbOwner", "IsDbDataWriter", "IsDbDdlAdmin",
    "CanInsert", "CanUpdate", "CanDelete", "CanExecute", "CanAlter",
)


# Session settings for every query connection, so CGRem stays out of the way of
# the live workload: no shared locks held, gives up after 5 s waiting on a lock,
# and always loses a deadlock rather than winning one against the API.
SESSION_SQL = """
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;
SET LOCK_TIMEOUT 5000;
SET DEADLOCK_PRIORITY LOW;
SET NOCOUNT ON;
SET ANSI_WARNINGS ON;
SET ARITHABORT ON;
"""


class NotReadOnly(Exception):
    """The login turned out to have write rights; nothing may run on it."""


def open_readonly(server: Server, database: str | None = None) -> pyodbc.Connection:
    """Connect, refuse if the login can write, and apply the session settings.

    The connection has autocommit off, so whatever runs on it sits inside a
    transaction that the caller always rolls back (see close_rollback).
    """
    conn = connect(server, database)
    try:
        perms = check_permissions(conn)
        if not perms["ReadOnly"]:
            raise NotReadOnly(
                f"Refusing to run on '{server.key}': login {perms['LoginName']} has write "
                f"rights in {perms['DatabaseName']} ({', '.join(perms['WriteRightsFound'])})."
            )
        conn.cursor().execute(SESSION_SQL)
        return conn
    except BaseException:
        conn.close()
        raise


def close_rollback(conn: pyodbc.Connection) -> None:
    """Undo anything the batch did (e.g. #temp tables) and close."""
    try:
        conn.rollback()
    finally:
        conn.close()


def check_permissions(conn: pyodbc.Connection) -> dict:
    cur = conn.cursor()
    cur.execute(PERMISSION_CHECK_SQL)
    cols = [c[0] for c in cur.description]
    row = dict(zip(cols, cur.fetchone()))
    conn.rollback()
    row["WriteRightsFound"] = [f for f in WRITE_FLAGS if row.get(f) == 1]
    row["ReadOnly"] = not row["WriteRightsFound"]
    return row
