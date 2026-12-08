/*
    Create_Login_CGRemReader.sql
    Creates one person's read-only SQL login for CGRem, e.g. [Christian.Garcia-Read].
    Everyone who runs CGRem gets their own, so the servers show who ran what.

    BEFORE YOU RUN IT: set @Login below (search for "SET THE LOGIN HERE") to
    Firstname.Lastname-Read. The script refuses the placeholder and any name that
    doesn't end in -Read. Use the same name on all four servers, and put it in that
    person's local.toml.

    RUN ORDER (sandbox first, PROD last). Any database: the script switches to master.
    You need to be sysadmin. Run the whole file with F5; there is no GO in it.
      1. MASK-SQL-2022   Arctech sandbox        CGRem key: sandbox
      2. MASK-SQL-DWH    sandbox DWH            CGRem key: sandbox_dwh
      3. HDS-SQL-DWH     DWH                    CGRem key: dwh
      4. HDS-SQL-2022    Arctech PROD           CGRem key: prod

    THE PASSWORD IS NEVER IN THIS FILE, AND NEVER IN A QUERY WINDOW
      This folder syncs to OneDrive and may go to git, so there is no password
      placeholder to fill in. Per server:
        1. Run this script. It creates the login with a random throwaway password
           that nobody sees, so nobody can log in with it yet.
        2. Set the real password in SSMS's own dialog: Object Explorer > Security >
           Logins > right-click the login > Properties > General. Type
           it in "Password" and "Confirm password", leave the tick boxes as they
           are (policy on, expiration off), OK. That dialog saves nothing to disk.
        3. Give CGRem the same password, in a terminal in the CGRem folder, on the
           PC of the person whose login it is:
               uv run cgrem-set-password <key>
           It asks for the password and puts it in Windows Credential Manager.
      If you set the password for someone else, pass it to them through the password
      manager, never by chat or email.
      Don't set it with ALTER LOGIN in a query window: SSMS can keep recovery
      copies of unsaved windows, and Documents is in OneDrive.
      Result set 1 shows PasswordSetByYou = No until step 2 is done. Run the script
      again any time to recheck; it never touches the password of a login that exists.

    WHAT THE LOGIN GETS (server level only, 4 grants)
      CONNECT ANY DATABASE          It can open every database on the server,
                                    including ones created later.
      SELECT ALL USER SECURABLES    It can read every table and view in every
                                    database: admin (the bkp_ backups too), msdb
                                    and anything added later. Nothing is held back.
      VIEW ANY DEFINITION           It can read the code of every procedure, view
                                    and function, and see logins, jobs and settings.
      VIEW SERVER STATE             It can read the DMVs. That includes the SQL text
                                    other sessions are running right now.
      Not given: any server role, any database user or role, EXECUTE. It can't run
      a stored procedure and it can't write anywhere on the server it logs in to.

    LINKED SERVERS: NOTHING IS CHANGED (Christian's decision, 30 Nov 2026)
      No sp_addlinkedsrvlogin, no linked-server change of any kind. The login rides
      on each linked server's default mapping, so a query through a linked server
      reaches the far end as that mapping's account, with that account's rights,
      not as a read-only login:
        on HDS-SQL-DWH     [PROD]           -> Arctech PROD      as Reports-Reader
        on HDS-SQL-2022    [172.31.1.100]   -> the DWH           as Reports-Reader
        on HDS-SQL-2022    [172.31.1.87]    -> old PROD, decommissioned (CGRem refuses it)
        on MASK-SQL-DWH    [172.31.1.152]   -> Arctech sandbox   as Archive-Reader
        on MASK-SQL-2022   [172.31.1.12]    -> LIVE Arctech PROD as Reports-Reader
        on MASK-SQL-2022   [172.31.1.247]   -> sandbox DWH       as Christian.Garcia
      The last one matters most: whatever Christian.Garcia can do on the sandbox
      DWH, this login can do there through [172.31.1.247], writes included, when
      it is used outside CGRem (in SSMS, say). CGRem's guard only lets reads through.

    SAFE TO RE-RUN
      If the login exists it is left as it is (password, default database, policy)
      and only the 4 grants are applied again, which changes nothing if they are
      already there.

    IF IT FAILS
      Every check runs before anything is changed. If a check fails, the script
      stops with a red error and has changed nothing. There is no transaction to
      roll back: if it ever stopped part-way, the login would exist with fewer
      grants than listed above, never more. Fix the cause and run it again.

    RESULT SETS
      1. The login: one row. Expect LoginType SQL_LOGIN, IsDisabled 0,
         DefaultDatabase master, PolicyChecked 1, ExpirationChecked 0.
      2. Its server permissions and server roles. Expect exactly 5 rows, all OK:
         CONNECT SQL (every login has it) and the 4 grants. Any server role, and
         any other permission, shows as NOT EXPECTED. (The public role doesn't
         show here; every login is in it.)
*/
USE master;

SET NOCOUNT ON;
SET XACT_ABORT ON;

DECLARE @Login SYSNAME = N'Firstname.Lastname-Read';      -- SET THE LOGIN HERE
DECLARE @Msg NVARCHAR(2048);
DECLARE @Sql NVARCHAR(MAX);
DECLARE @Throwaway NVARCHAR(128);
DECLARE @Action NVARCHAR(60);
DECLARE @CgremKey NVARCHAR(20);
DECLARE @Problems INT;

/* ---------------------------------------------------------------------------
   Checks. Nothing has been changed yet.
--------------------------------------------------------------------------- */

-- 1. Only the four known servers. (NOT IN is never true for a NULL, hence the IS NULL.)
IF @@SERVERNAME IS NULL
OR @@SERVERNAME NOT IN (N'MASK-SQL-2022', N'MASK-SQL-DWH', N'HDS-SQL-DWH', N'HDS-SQL-2022')
BEGIN
    SET @Msg = CONCAT(
          N'Stopped, nothing changed: this server is '
        , COALESCE(@@SERVERNAME, N'(no name)')
        , N'. The script only runs on MASK-SQL-2022, MASK-SQL-DWH, HDS-SQL-DWH and HDS-SQL-2022.');
    THROW 50001, @Msg, 1;
END;

-- 2. Creating logins and granting server permissions needs sysadmin.
IF COALESCE(IS_SRVROLEMEMBER('sysadmin'), 0) <> 1
BEGIN
    SET @Msg = CONCAT(
          N'Stopped, nothing changed: you are connected as '
        , SUSER_SNAME()
        , N', which is not a sysadmin on this server.');
    THROW 50002, @Msg, 1;
END;

-- 3. A real name, of the agreed shape. Only letters, digits, dots and hyphens,
--    so nothing odd reaches the dynamic SQL below (which uses QUOTENAME as well).
IF @Login = N'Firstname.Lastname-Read'
OR @Login NOT LIKE N'%_-Read'
OR @Login LIKE N'%[^A-Za-z0-9.-]%'
BEGIN
    SET @Msg = CONCAT(
          N'Stopped, nothing changed: @Login is '
        , @Login
        , N'. Set it at the top of the script to Firstname.Lastname-Read '
        , N'(letters, digits, dots and hyphens only, ending in -Read).');
    THROW 50004, @Msg, 1;
END;

-- 4. If the name is already taken, it must be a SQL login (not a Windows login or a server role).
IF EXISTS (
    SELECT 1
    FROM sys.server_principals sp
    WHERE sp.name = @Login
    AND sp.type <> 'S'
)
BEGIN
    SET @Msg = CONCAT(
          N'Stopped, nothing changed: a server principal called '
        , @Login
        , N' already exists and it is not a SQL login.');
    THROW 50003, @Msg, 1;
END;

SET @CgremKey = CASE @@SERVERNAME
                    WHEN N'MASK-SQL-2022' THEN N'sandbox'
                    WHEN N'MASK-SQL-DWH'  THEN N'sandbox_dwh'
                    WHEN N'HDS-SQL-DWH'   THEN N'dwh'
                    WHEN N'HDS-SQL-2022'  THEN N'prod'
                END;

/* ---------------------------------------------------------------------------
   The login. Skipped when it already exists.
--------------------------------------------------------------------------- */

IF EXISTS (
    SELECT 1
    FROM sys.server_principals sp
    WHERE sp.name = @Login
)
BEGIN
    SET @Action = N'Already existed, left as it was';
END
ELSE
BEGIN
    -- A throwaway password: 4 fixed characters so it meets the complexity policy,
    -- then 64 random hex characters. It is built here, used once and never shown.
    -- CREATE LOGIN can't take a variable, hence the dynamic SQL.
    SET @Throwaway = N'Tw1!' + CONVERT(NVARCHAR(64), CRYPT_GEN_RANDOM(32), 2);
    SET @Sql = N'CREATE LOGIN ' + QUOTENAME(@Login) + N' WITH PASSWORD = N''' + @Throwaway + N''''
             + N', DEFAULT_DATABASE = [master], CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;';
    EXEC sys.sp_executesql @Sql;
    SET @Sql = NULL;
    SET @Throwaway = NULL;
    SET @Action = N'Created just now';
END;

/* ---------------------------------------------------------------------------
   The 4 grants. Granting something already granted changes nothing.
   GRANT can't take a variable either, hence the dynamic SQL.
--------------------------------------------------------------------------- */

SET @Sql = N'GRANT CONNECT ANY DATABASE TO ' + QUOTENAME(@Login) + N';'
         + N' GRANT SELECT ALL USER SECURABLES TO ' + QUOTENAME(@Login) + N';'
         + N' GRANT VIEW ANY DEFINITION TO ' + QUOTENAME(@Login) + N';'
         + N' GRANT VIEW SERVER STATE TO ' + QUOTENAME(@Login) + N';';
EXEC sys.sp_executesql @Sql;
SET @Sql = NULL;

/* ---------------------------------------------------------------------------
   Verify.
--------------------------------------------------------------------------- */

-- 1. The login
SELECT
      @@SERVERNAME ServerName
    , sl.name LoginName
    , sl.type_desc LoginType
    , sl.is_disabled IsDisabled
    , sl.default_database_name DefaultDatabase
    , sl.is_policy_checked PolicyChecked
    , sl.is_expiration_checked ExpirationChecked
    , sl.create_date CreateDate
    , CONVERT(DATETIME, LOGINPROPERTY(sl.name, 'PasswordLastSetTime')) PasswordLastSet
    , IIF(DATEDIFF(SECOND, sl.create_date, CONVERT(DATETIME, LOGINPROPERTY(sl.name, 'PasswordLastSetTime'))) > 5
        , N'Yes'
        , N'No: still the throwaway. Set it in Login Properties') PasswordSetByYou
    , @Action ThisRun
    , @CgremKey CgremKey
FROM sys.sql_logins sl
WHERE sl.name = @Login;

-- 2. Server permissions and server roles.
--    The catalog's permission_name / state_desc / class_desc columns have their own
--    collation, so they are collated once here, on the way into table variables,
--    and everything after that compares like with like.
DECLARE @Expected TABLE (
      PermissionName NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY
);

DECLARE @Granted TABLE (
      ClassDesc NVARCHAR(60) COLLATE DATABASE_DEFAULT NOT NULL
    , PermissionName NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL
    , StateDesc NVARCHAR(60) COLLATE DATABASE_DEFAULT NOT NULL
);

DECLARE @Check TABLE (
      Kind NVARCHAR(30) COLLATE DATABASE_DEFAULT NOT NULL
    , Name NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL
    , State NVARCHAR(60) COLLATE DATABASE_DEFAULT NOT NULL
    , Verdict NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL
);

INSERT INTO @Expected (PermissionName)
VALUES
      (N'CONNECT SQL')
    , (N'CONNECT ANY DATABASE')
    , (N'SELECT ALL USER SECURABLES')
    , (N'VIEW ANY DEFINITION')
    , (N'VIEW SERVER STATE');

INSERT INTO @Granted (ClassDesc, PermissionName, StateDesc)
SELECT
      pe.class_desc COLLATE DATABASE_DEFAULT
    , pe.permission_name COLLATE DATABASE_DEFAULT
    , pe.state_desc COLLATE DATABASE_DEFAULT
FROM sys.server_permissions pe
JOIN sys.server_principals sp ON sp.principal_id = pe.grantee_principal_id
WHERE sp.name = @Login;

-- Expected and granted side by side: a row in only one of them is a problem.
INSERT INTO @Check (Kind, Name, State, Verdict)
SELECT
      N'Server permission'
    , COALESCE(e.PermissionName, g.PermissionName)
    , COALESCE(g.StateDesc, N'(not granted)')
    , CASE
          WHEN g.PermissionName IS NULL THEN N'MISSING: run the script again'
          WHEN g.StateDesc <> N'GRANT' THEN N'NOT EXPECTED: should be a plain GRANT'
          ELSE N'OK'
      END
FROM @Expected e
LEFT JOIN @Granted g ON g.PermissionName = e.PermissionName
                    AND g.ClassDesc = N'SERVER';

INSERT INTO @Check (Kind, Name, State, Verdict)
SELECT
      CONCAT(N'Permission on ', g.ClassDesc)
    , g.PermissionName
    , g.StateDesc
    , N'NOT EXPECTED: not one of the 4 grants'
FROM @Granted g
WHERE NOT EXISTS (
    SELECT 1
    FROM @Expected e
    WHERE e.PermissionName = g.PermissionName
    AND g.ClassDesc = N'SERVER'
);

INSERT INTO @Check (Kind, Name, State, Verdict)
SELECT
      N'Server role'
    , r.name COLLATE DATABASE_DEFAULT
    , N'MEMBER'
    , N'NOT EXPECTED: the login should be in no server role'
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id
WHERE m.name = @Login;

SELECT
      c.Kind
    , c.Name
    , c.State
    , c.Verdict
FROM @Check c
ORDER BY
      IIF(c.Verdict = N'OK', 1, 0)
    , c.Kind
    , c.Name;

SELECT @Problems = COUNT(*)
FROM @Check c
WHERE c.Verdict <> N'OK';

IF @Problems = 0
BEGIN
    SET @Msg = CONCAT(N'OK on ', @@SERVERNAME, N': the login has CONNECT SQL and the 4 grants, nothing else, and no server role.');
END
ELSE
BEGIN
    SET @Msg = CONCAT(N'CHECK ', @@SERVERNAME, N': ', @Problems, N' row(s) in result set 2 are not OK. Read them before going on to the next server.');
END;

PRINT @Msg;

SET @Msg = CONCAT(
      N'Next: set the password in Login Properties (see the header), then run:  uv run cgrem-set-password '
    , @CgremKey);

PRINT @Msg;
