SELECT severity, object, problem, fix_hint
FROM (
(SELECT 'HIGH'::text AS severity, format('%I.%I', n.nspname, c.relname) AS object,
       'RLS_DISABLED'::text AS problem,
       'Enable RLS and add least-privilege grants and policies; isolate materialized views and foreign tables.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  AND c.relkind IN ('r', 'p', 'm', 'f') AND NOT c.relrowsecurity)
UNION ALL
(SELECT 'MEDIUM'::text AS severity, format('%I.%I', n.nspname, c.relname) AS object,
       'RLS_NO_POLICIES'::text AS problem,
       'Keep RLS enabled; add only the intended role and row predicates, or document intentional deny-all.'::text AS fix_hint
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks')
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
  AND c.relkind IN ('r', 'p') AND c.relrowsecurity
  AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))
UNION ALL
(SELECT 'HIGH'::text AS severity,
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
                                pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true')))
UNION ALL
(SELECT 'HIGH'::text AS severity,
       format('%I.%I / %I', n.nspname, c.relname, p.polname) AS object,
       'USER_METADATA_AUTHORIZATION'::text AS problem,
       'Authorize with auth.uid() and server-controlled membership data; never trust user-editable metadata.'::text AS fix_hint
FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE (n.nspname !~ '^pg_' AND n.nspname NOT IN
    ('information_schema', 'auth', 'storage', 'realtime', '_realtime',
     'supabase_functions', 'supabase_migrations', 'extensions', 'graphql',
     'graphql_public', 'vault', 'net', 'pgbouncer', 'cron', 'pgsodium', 'pgsodium_masks') OR n.nspname = 'storage')
  AND concat_ws(' ', pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid))
      ~* 'user_metadata')
UNION ALL
(SELECT CASE WHEN c.relkind <> 'S' AND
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
    OR (c.relkind = 'S' AND has_sequence_privilege('anon', c.oid, 'USAGE,SELECT,UPDATE'))))
UNION ALL
(SELECT 'HIGH'::text AS severity,
       format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)) AS object,
       'UNSAFE_SECURITY_DEFINER'::text AS problem,
       'Set a trusted search_path (prefer empty with qualified names), revoke PUBLIC/anon EXECUTE and authorize callers inside the function.'::text AS fix_hint
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.prosecdef
  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
  AND (NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) setting WHERE setting LIKE 'search_path=%')
       OR has_function_privilege('anon', p.oid, 'EXECUTE')
       OR EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                  WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')))
UNION ALL
(WITH RECURSIVE dependencies(view_id, relation_id) AS (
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
              WHERE d.view_id = c.oid AND base.relrowsecurity))
UNION ALL
(SELECT 'MEDIUM'::text AS severity, format('storage.buckets / %s', b.id) AS object,
       'PUBLIC_STORAGE_BUCKET'::text AS problem,
       'Use a private bucket for sensitive files; public downloads bypass object SELECT policies.'::text AS fix_hint
FROM storage.buckets b WHERE b.public
UNION ALL
SELECT 'HIGH'::text AS severity, format('storage.objects / %I', p.polname) AS object,
       'UNRESTRICTED_STORAGE_POLICY'::text AS problem,
       'Restrict each operation by bucket_id and owner_id; check both USING and WITH CHECK for updates.'::text AS fix_hint
FROM pg_policy p
WHERE p.polrelid = 'storage.objects'::regclass
  AND EXISTS (SELECT 1 FROM unnest(p.polroles) role_id
              WHERE role_id = 0 OR pg_has_role('anon', role_id, 'USAGE')
                    OR pg_has_role('authenticated', role_id, 'USAGE'))
  AND (regexp_replace(coalesce(pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true'
    OR regexp_replace(coalesce(pg_get_expr(p.polwithcheck, p.polrelid),
                              pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true'))
) findings
ORDER BY CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, object, problem;
