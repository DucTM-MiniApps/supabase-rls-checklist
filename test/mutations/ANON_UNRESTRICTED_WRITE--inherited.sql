CREATE ROLE visitor_group NOLOGIN; GRANT visitor_group TO anon; CREATE POLICY group_insert ON public.messages FOR INSERT TO visitor_group WITH CHECK (true);
