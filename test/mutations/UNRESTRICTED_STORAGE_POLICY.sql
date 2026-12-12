CREATE POLICY open_read_again ON storage.objects FOR SELECT TO authenticated USING (true);
