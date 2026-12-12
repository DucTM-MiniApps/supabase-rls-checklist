CREATE POLICY open_new_row ON public.messages FOR UPDATE TO anon USING (owner_id = auth.uid()) WITH CHECK (true);
