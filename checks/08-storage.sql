SELECT 'MEDIUM'::text AS severity, format('storage.buckets / %s', b.id) AS object,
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
                              pg_get_expr(p.polqual, p.polrelid), ''), '[()[:space:]]', '', 'g') = 'true');
