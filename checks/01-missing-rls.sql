SELECT 'HIGH'::text AS severity, format('%I.%I', n.nspname, c.relname) AS object,
       'RLS_DISABLED'::text AS problem,
       'Enable RLS and add least-privilege grants and policies; isolate materialized views and foreign tables.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  AND c.relkind IN ('r', 'p', 'm', 'f') AND NOT c.relrowsecurity;
