CREATE POLICY metadata_again ON public.messages FOR SELECT TO authenticated USING ((auth.jwt() ->> 'user_metadata') IS NOT NULL);
