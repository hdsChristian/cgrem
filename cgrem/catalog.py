"""Fixed catalog queries behind the browse tools. They're written here, not by
Claude, so they skip the guard; values come in as ? parameters, never pasted in.
Catalog *_desc columns are only ever selected on their own, never mixed with
literals or user columns, so the Arctech collation clash can't bite."""

LIST_DATABASES = """
SELECT
      d.name DatabaseName
    , d.state_desc State
    , d.recovery_model_desc RecoveryModel
    , d.compatibility_level CompatLevel
    , HAS_DBACCESS(d.name) CanAccess
FROM sys.databases d
ORDER BY
      d.name
"""

KIND_TYPES = {
    "tables": ("U",),
    "views": ("V",),
    "procs": ("P",),
    "functions": ("FN", "IF", "TF"),
}
KIND_TYPES["all"] = sum(KIND_TYPES.values(), ())

LIST_OBJECTS = """
SELECT TOP (1000)
      s.name SchemaName
    , o.name ObjectName
    , o.type_desc ObjectType
    , p.RowCt
    , o.create_date CreatedDt
    , o.modify_date ModifiedDt
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
OUTER APPLY (
    SELECT SUM(pt.rows) RowCt
    FROM sys.partitions pt
    WHERE pt.object_id = o.object_id
    AND pt.index_id IN (0, 1)
) p
WHERE o.is_ms_shipped = 0
AND o.type IN ({types})
AND (? IS NULL OR s.name = ?)
AND (? IS NULL OR o.name LIKE ?)
ORDER BY
      s.name
    , o.name
"""

DESCRIBE_COLUMNS = """
SELECT
      c.column_id ColumnId
    , c.name ColumnName
    , t.name TypeName
    , c.max_length MaxLength
    , c.precision Precision
    , c.scale Scale
    , c.is_nullable IsNullable
    , c.is_identity IsIdentity
    , c.is_computed IsComputed
FROM sys.columns c
JOIN sys.types t ON t.user_type_id = c.user_type_id
WHERE c.object_id = OBJECT_ID(?)
ORDER BY
      c.column_id
"""

DESCRIBE_INDEXES = """
SELECT
      i.name IndexName
    , i.type_desc IndexType
    , i.is_primary_key IsPrimaryKey
    , i.is_unique IsUnique
    , i.has_filter HasFilter
    , i.filter_definition FilterDefinition
    , k.KeyColumns
    , inc.IncludedColumns
FROM sys.indexes i
OUTER APPLY (
    SELECT STRING_AGG(c.name + IIF(ic.is_descending_key = 1, N' DESC', N''), N', ')
           WITHIN GROUP (ORDER BY ic.key_ordinal) KeyColumns
    FROM sys.index_columns ic
    JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
    WHERE ic.object_id = i.object_id
    AND ic.index_id = i.index_id
    AND ic.is_included_column = 0
    AND ic.key_ordinal > 0
) k
OUTER APPLY (
    SELECT STRING_AGG(c.name, N', ') IncludedColumns
    FROM sys.index_columns ic
    JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
    WHERE ic.object_id = i.object_id
    AND ic.index_id = i.index_id
    AND ic.is_included_column = 1
) inc
WHERE i.object_id = OBJECT_ID(?)
AND i.type > 0
ORDER BY
      i.index_id
"""

GET_DEFINITION = """
SELECT
      OBJECT_SCHEMA_NAME(OBJECT_ID(?)) SchemaName
    , OBJECT_NAME(OBJECT_ID(?)) ObjectName
    , OBJECT_DEFINITION(OBJECT_ID(?)) Definition
"""
