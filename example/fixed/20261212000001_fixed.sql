-- Local repair migration, kept outside migrations so the broken state can be tested first.
ALTER TABLE app_data.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_notes ON app_data.notes FOR SELECT TO authenticated USING (owner_id = auth.uid());
CREATE POLICY own_profile ON public.profiles FOR SELECT TO authenticated USING (id = auth.uid());

DROP POLICY open_insert ON public.messages;
DROP POLICY open_update ON public.messages;
DROP POLICY open_delete ON public.messages;
DROP POLICY metadata_admin ON public.messages;
CREATE POLICY own_messages ON public.messages FOR ALL TO authenticated
  USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

REVOKE ALL ON public.audit_entries FROM anon, PUBLIC;
REVOKE ALL ON SEQUENCE public.ticket_number FROM anon, PUBLIC;
ALTER FUNCTION public.read_profile_count() SET search_path = '';
REVOKE ALL ON FUNCTION public.read_profile_count() FROM anon, authenticated, PUBLIC;
ALTER VIEW public.profile_export SET (security_invoker = true);

UPDATE storage.buckets SET public = false WHERE id = 'documents';
DROP POLICY open_upload ON storage.objects;
CREATE POLICY own_upload ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (bucket_id = 'documents' AND owner_id = (SELECT auth.uid())::text);
