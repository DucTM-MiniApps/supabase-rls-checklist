-- Deliberately unsafe. Disposable local database only.
CREATE SCHEMA app_data;
CREATE TABLE app_data.notes (id integer PRIMARY KEY, owner_id uuid, body text);
GRANT USAGE ON SCHEMA app_data TO authenticated;
GRANT SELECT ON app_data.notes TO authenticated;

CREATE TABLE public.profiles (id uuid PRIMARY KEY, private_note text);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.profiles TO authenticated;

CREATE TABLE public.messages (id integer PRIMARY KEY, owner_id uuid, body text);
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.messages TO authenticated;
CREATE POLICY open_insert ON public.messages FOR INSERT TO anon WITH CHECK (true);
CREATE POLICY open_update ON public.messages FOR UPDATE TO public USING (true) WITH CHECK (true);
CREATE POLICY open_delete ON public.messages FOR DELETE TO anon USING (true);
CREATE POLICY metadata_admin ON public.messages FOR SELECT TO authenticated
  USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

CREATE TABLE public.audit_entries (id integer PRIMARY KEY, owner_id uuid);
ALTER TABLE public.audit_entries ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.audit_entries TO authenticated;
CREATE POLICY own_audit ON public.audit_entries FOR SELECT TO authenticated USING (owner_id = auth.uid());
GRANT TRUNCATE, REFERENCES, TRIGGER ON public.audit_entries TO anon;
CREATE SEQUENCE public.ticket_number;
GRANT USAGE ON SEQUENCE public.ticket_number TO anon;

CREATE FUNCTION public.read_profile_count() RETURNS bigint LANGUAGE sql SECURITY DEFINER
  AS $$ SELECT count(*) FROM public.profiles $$;
CREATE VIEW public.profile_export AS SELECT * FROM public.profiles;
GRANT SELECT ON public.profile_export TO authenticated;

INSERT INTO storage.buckets (id, name, public) VALUES ('documents', 'documents', true);
CREATE POLICY open_upload ON storage.objects FOR INSERT TO authenticated WITH CHECK (true);

REVOKE ALL ON public.profiles, public.messages, public.profile_export FROM anon, PUBLIC;
REVOKE SELECT, INSERT, UPDATE, DELETE ON public.audit_entries FROM anon, PUBLIC;
