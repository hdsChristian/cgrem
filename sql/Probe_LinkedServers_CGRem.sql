/*
    Probe_LinkedServers_CGRem.sql
    Read-only. Run on each server (sandbox, HDS-SQL-DWH, HDS-SQL-2022), any database.

    Why: Christian.Garcia-Read will query through the linked servers. A linked server
    logs into the remote server as whatever its login mapping says. If a server has a
    DEFAULT mapping (LocalLogin = '<all logins>') to a fixed remote account, the new
    read-only login would reach the remote server as THAT account, with its rights,
    which may include writes. This shows the mappings. Ran 30 Nov 2026 on all four
    servers; Christian decided the login rides on the default mappings, so the
    login script changes no linked server.

    Result sets
      1. Server and whether Christian.Garcia-Read already exists
      2. Linked servers and what each allows (data access, RPC out)
      3. Login mappings per linked server
*/
SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

-- 1. Server and login
SELECT
      @@SERVERNAME ServerName
    , SERVERPROPERTY('ProductVersion') ProductVersion
    , SERVERPROPERTY('Edition') Edition
    , (SELECT COUNT(*) FROM sys.server_principals WHERE name = N'Christian.Garcia-Read') ReadLoginExists;

-- 2. Linked servers
SELECT
      s.server_id ServerId
    , s.name LinkedServer
    , s.product Product
    , s.provider Provider
    , s.data_source DataSource
    , s.catalog DefaultCatalog
    , s.is_data_access_enabled DataAccess
    , s.is_rpc_out_enabled RpcOut
    , s.is_remote_proc_transaction_promotion_enabled DistributedTranPromotion
    , s.modify_date ModifyDate
FROM sys.servers s
WHERE s.is_linked = 1
ORDER BY
      s.name;

-- 3. Login mappings. LocalLogin '<all logins>' is the default every unmapped login uses.
SELECT
      s.name LinkedServer
    , IIF(ll.local_principal_id = 0, N'<all logins>', sp.name) LocalLogin
    , ll.uses_self_credential UsesOwnCredentials
    , ll.remote_name RemoteLogin
    , ll.modify_date ModifyDate
FROM sys.linked_logins ll
JOIN sys.servers s ON s.server_id = ll.server_id
LEFT JOIN sys.server_principals sp ON sp.principal_id = ll.local_principal_id
WHERE s.is_linked = 1
ORDER BY
      s.name
    , ll.local_principal_id;
