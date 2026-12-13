-- Disposable local example only. Review business rules before adapting these repairs.
-- Re-running this file preserves the same grants and ownership rules.

-- 01/02: enable note isolation and restore owner-only profile reads.
ALTER TABLE app_data.notes ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_notes ON app_data.notes;
CREATE POLICY own_notes ON app_data.notes FOR SELECT TO authenticated USING (owner_id = auth.uid());
DROP POLICY IF EXISTS own_profile ON public.profiles;
CREATE POLICY own_profile ON public.profiles FOR SELECT TO authenticated USING (id = auth.uid());

-- 03/04: remove broad writes and user-editable authorization; retain owner access.
DROP POLICY IF EXISTS open_insert ON public.messages;
DROP POLICY IF EXISTS open_update ON public.messages;
DROP POLICY IF EXISTS open_delete ON public.messages;
DROP POLICY IF EXISTS metadata_admin ON public.messages;
DROP POLICY IF EXISTS own_messages ON public.messages;
CREATE POLICY own_messages ON public.messages FOR ALL TO authenticated
  USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

-- 05: remove anonymous table and sequence privileges at their source.
REVOKE ALL ON public.audit_entries FROM anon, PUBLIC;
REVOKE ALL ON SEQUENCE public.ticket_number FROM anon, PUBLIC;
-- 06: backend-only definer function, with fully qualified body references.
ALTER FUNCTION public.read_profile_count() SET search_path = '';
REVOKE ALL ON FUNCTION public.read_profile_count() FROM anon, authenticated, PUBLIC;
-- 07: apply the caller's permissions and base-table RLS to the view.
ALTER VIEW public.profile_export SET (security_invoker = true);

-- 08: private documents; only authenticated owners may upload.
UPDATE storage.buckets SET public = false WHERE id = 'documents';
DROP POLICY IF EXISTS open_upload ON storage.objects;
DROP POLICY IF EXISTS own_upload ON storage.objects;
CREATE POLICY own_upload ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (bucket_id = 'documents' AND owner_id = (SELECT auth.uid())::text);
