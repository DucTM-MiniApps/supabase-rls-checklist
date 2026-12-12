SELECT 'HIGH'::text AS severity,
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
      ~* 'user_metadata';
