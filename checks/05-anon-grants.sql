SELECT CASE WHEN c.relkind <> 'S' AND
                 (has_table_privilege('anon', c.oid, 'TRUNCATE') OR
                  has_table_privilege('anon', c.oid, 'TRIGGER') OR
                  has_table_privilege('anon', c.oid, 'REFERENCES'))
            THEN 'HIGH' ELSE 'MEDIUM' END::text AS severity,
       format('%I.%I', n.nspname, c.relname) AS object,
       'ANON_PRIVILEGES_REVIEW'::text AS problem,
       'Review effective anonymous grants, including PUBLIC and inherited roles; revoke unused table, column and sequence privileges.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  AND ((c.relkind IN ('r', 'p', 'v', 'm', 'f') AND
        (has_table_privilege('anon', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
         has_any_column_privilege('anon', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')))
    OR (c.relkind = 'S' AND has_sequence_privilege('anon', c.oid, 'USAGE,SELECT,UPDATE')));
