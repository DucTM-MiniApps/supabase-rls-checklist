SELECT 'HIGH'::text AS severity,
       format('%I.%I / %I', n.nspname, c.relname, p.polname) AS object,
       'ANON_UNRESTRICTED_WRITE'::text AS problem,
       'Replace the policy: restrict roles and both old-row USING and new-row WITH CHECK predicates.'::text AS fix_hint
FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND p.polcmd IN ('a', 'w', 'd', '*')
  AND EXISTS (SELECT 1 FROM unnest(p.polroles) role_id
              WHERE role_id = 0 OR pg_has_role('anon', role_id, 'USAGE'))
  AND ((p.polcmd IN ('w', 'd', '*') AND
        regexp_replace(coalesce(pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true')
    OR (p.polcmd IN ('a', 'w', '*') AND
        regexp_replace(coalesce(pg_get_expr(p.polwithcheck, p.polrelid),
                                pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true'));
