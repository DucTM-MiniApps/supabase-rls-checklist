SELECT 'MEDIUM'::text AS severity, format('%I.%I', n.nspname, c.relname) AS object,
       'RLS_NO_POLICIES'::text AS problem,
       'Keep RLS enabled; add only the intended role and row predicates, or document intentional deny-all.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  AND c.relkind IN ('r', 'p') AND c.relrowsecurity
  AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid);
