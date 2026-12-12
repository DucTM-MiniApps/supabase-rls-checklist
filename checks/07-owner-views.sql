WITH RECURSIVE dependencies(view_id, relation_id) AS (
  SELECT r.ev_class, d.refobjid
  FROM pg_rewrite r JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
  WHERE d.refclassid = 'pg_class'::regclass AND d.refobjid <> r.ev_class
  UNION
  SELECT dependencies.view_id, d.refobjid
  FROM dependencies JOIN pg_rewrite r ON r.ev_class = dependencies.relation_id
  JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
  WHERE d.refclassid = 'pg_class'::regclass AND d.refobjid <> r.ev_class
)
SELECT 'HIGH'::text AS severity, format('%I.%I', n.nspname, c.relname) AS object,
       'VIEW_BYPASSES_RLS'::text AS problem,
       'On PostgreSQL 15+, set security_invoker = true on every view in the chain; otherwise revoke client access.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks') AND c.relkind = 'v'
  AND NOT EXISTS (SELECT 1 FROM unnest(c.reloptions) option
                  WHERE option ~ '^security_invoker=(true|on|1)$')
  AND EXISTS (SELECT 1 FROM dependencies d JOIN pg_class base ON base.oid = d.relation_id
              WHERE d.view_id = c.oid AND base.relrowsecurity);
