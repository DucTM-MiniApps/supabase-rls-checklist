# Supabase RLS & grants checklist

A SQL checklist for Supabase applications built with Lovable, Bolt, or your own code.
It looks for common authorization mistakes in PostgreSQL catalogs and Storage metadata.
Each check returns `severity`, `object`, `problem`, and `fix_hint`. `HIGH` means a potentially
unsafe access path; `MEDIUM` means a configuration that needs an intent review.

## Run the checks

Paste [checks/all.sql](checks/all.sql) into the Supabase SQL Editor and run it as the
project database administrator. Alternatively, run any numbered file separately.
The files contain only read queries, require no installation, and do not change data.
They need Supabase's `anon` and `authenticated` roles and the Storage schema; use
PostgreSQL 15 or later for the view repair examples.

Checks include `public` and custom schemas, excluding PostgreSQL, known Supabase-managed
schemas, and extension-owned relations/functions. A custom schema is checked even if
it is not exposed through the Data API: catalog SQL cannot determine your API exposure
settings. Review those settings separately. Storage has its own dedicated check.

Findings are review candidates, not a proof of exploitability. RLS and SQL grants are
separate gates: a permissive policy still needs the corresponding grant and schema
`USAGE`. Owners, superusers, and roles with `BYPASSRLS` can bypass ordinary RLS.
An empty result is not a security certification. These checks do not evaluate arbitrary
Boolean expressions, function bodies, application code, default privileges for future
objects, or every possible policy composition. Review Security Advisor and test real
anonymous, signed-in, cross-user, and administrative requests as well.

## Contents

1. [Missing RLS on application relations](#1-missing-rls-on-application-relations)
2. [RLS enabled without policies](#2-rls-enabled-without-policies)
3. [Unrestricted anonymous writes](#3-unrestricted-anonymous-writes)
4. [Authorization using user metadata](#4-authorization-using-user-metadata)
5. [Anonymous table and sequence grants](#5-anonymous-table-and-sequence-grants)
6. [Unsafe SECURITY DEFINER functions](#6-unsafe-security-definer-functions)
7. [Views that bypass underlying RLS](#7-views-that-bypass-underlying-rls)
8. [Public buckets and unrestricted Storage policies](#8-public-buckets-and-unrestricted-storage-policies)

The SQL below illustrates repairs for the disposable example. Adapt names, roles, and
business rules before using a repair in your application. Replacing a policy means
removing the unsafe policy: adding a restrictive-looking permissive policy beside it
usually leaves the broad access path open.

## 1. Missing RLS on application relations

**Problem:** A table in `public` or a custom schema has RLS disabled. If `anon` has
`SELECT` and schema access, a table such as `profiles` can expose every user's private
notes. Writes can be exposed in the same way.

**Check:** [01-missing-rls.sql](checks/01-missing-rls.sql), `RLS_DISABLED`.
It includes ordinary and partitioned tables, materialized views, and foreign tables.
Ordinary views are covered by check 7. Partition children are checked too because
direct access to a child needs its own protection.

**Repair:** Enable RLS on tables and add only intended grants and policies. For example:

```sql
ALTER TABLE app_data.notes ENABLE ROW LEVEL SECURITY;
GRANT USAGE ON SCHEMA app_data TO authenticated;
GRANT SELECT ON app_data.notes TO authenticated;
CREATE POLICY own_notes ON app_data.notes FOR SELECT TO authenticated
  USING (owner_id = (SELECT auth.uid()));
```

RLS cannot be enabled on materialized views or foreign tables. Revoke client access
and expose an appropriately secured alternative instead:

```sql
-- Substitute the actual materialized view or foreign table name.
REVOKE ALL ON app_data.report_cache FROM anon, authenticated, PUBLIC;
```

## 2. RLS enabled without policies

**Problem:** A table has RLS but no policy. Ordinary client roles are denied every row.
For example, the app cannot read a user's profile, and someone may respond by disabling
RLS, exposing all profiles. Intentional deny-all tables are valid; keep them denied.

**Check:** [02-no-policies.sql](checks/02-no-policies.sql), `RLS_NO_POLICIES`.

**Repair:** Keep RLS and grant the intended operation with an ownership policy:

```sql
GRANT SELECT ON public.profiles TO authenticated;
CREATE POLICY own_profile ON public.profiles FOR SELECT TO authenticated
  USING (id = (SELECT auth.uid()));
```

## 3. Unrestricted anonymous writes

**Problem:** An applicable `anon` or `PUBLIC` policy contains literal `true` for a write
predicate. With grants, anyone can insert messages, change other users' messages, or
delete them. `PUBLIC` is a PostgreSQL pseudo-role that includes every role; it is not
the `public` schema. `ALL` policies and inherited anonymous roles are included.

**Check:** [03-open-writes.sql](checks/03-open-writes.sql), `ANON_UNRESTRICTED_WRITE`.
Both `USING` and `WITH CHECK` are inspected, including the implicit `WITH CHECK` fallback
to `USING`. Whitespace and parentheses around literal `true` are ignored. Expressions
such as `1 = 1`, helper functions, and logically equivalent OR expressions need manual review.

**Repair:** Remove each broad policy, restrict the role, and validate both existing and
replacement rows. UPDATE also needs a matching SELECT policy.

```sql
DROP POLICY open_insert ON public.messages;
DROP POLICY open_update ON public.messages;
DROP POLICY open_delete ON public.messages;
CREATE POLICY own_messages ON public.messages FOR ALL TO authenticated
  USING (owner_id = (SELECT auth.uid()))
  WITH CHECK (owner_id = (SELECT auth.uid()));
REVOKE ALL ON public.messages FROM anon, PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.messages TO authenticated;
```

## 4. Authorization using user metadata

**Problem:** A policy trusts `auth.jwt() -> 'user_metadata'` for permission decisions.
A user can change their own metadata, so a policy trusting a metadata `role = admin`
can let them grant themselves access to other users' rows.

**Check:** [04-user-metadata.sql](checks/04-user-metadata.sql), `USER_METADATA_AUTHORIZATION`.
The text match is deliberately conservative and reports any policy reference to
`user_metadata`, including `->>`, `#>>`, and Storage policies. Indirect use inside a
helper function is outside this check.

**Repair:** Use `auth.uid()` for ownership, or a server-controlled membership table for
roles. Server-managed JWT app metadata can be useful but remains stale until refresh.
Never allow users to update their own authoritative membership or role fields.

```sql
DROP POLICY metadata_admin ON public.messages;
-- If check 3's repair was already applied, own_messages already enforces ownership.
-- Otherwise add a SELECT policy for the application's intended ownership rule:
CREATE POLICY own_message_reads ON public.messages FOR SELECT TO authenticated
  USING (owner_id = (SELECT auth.uid()));
```

## 5. Anonymous table and sequence grants

**Problem:** `anon` can hold unnecessary privileges directly, through `PUBLIC`, or via
inherited roles. `TRUNCATE` is not constrained by RLS; a grant can allow clearing an
entire table. Even a SELECT grant can expose sensitive data when another protection
is absent. Sequence `USAGE`/`UPDATE` can let anonymous callers consume sequence values.

**Check:** [05-anon-grants.sql](checks/05-anon-grants.sql), `ANON_PRIVILEGES_REVIEW`.
Effective table, column, and sequence permissions are checked. `TRUNCATE`, `TRIGGER`,
and `REFERENCES` receive HIGH severity; all other anonymous grants receive MEDIUM for
manual review. A public product catalog may legitimately need anonymous SELECT.
Supabase's historical default privileges grant all table privileges in `public` to `anon`,
so on many projects this check lists most tables until you revoke what the app does not use.
This check cannot infer which columns are sensitive or which grants your app needs.

**Repair:** Revoke excess permissions at their source, including inherited-role grants.
Column grants survive a table-level revoke; remove them explicitly when present.

```sql
REVOKE ALL ON public.audit_entries FROM anon, PUBLIC;
REVOKE ALL ON SEQUENCE public.ticket_number FROM anon, PUBLIC;
-- Example for an existing column-level grant:
REVOKE SELECT (private_note) ON public.profiles FROM anon, PUBLIC;
-- Review future-object defaults for the actual object-creating role too:
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon;
```

## 6. Unsafe SECURITY DEFINER functions

**Problem:** A `SECURITY DEFINER` function in `public` runs with its owner's privileges.
An unset `search_path` can resolve an attacker-controlled object. Anonymous or PUBLIC
EXECUTE can expose privileged operations through RPC, such as reading all profiles.
A fixed search path alone does not authorize the caller.

**Check:** [06-definer-functions.sql](checks/06-definer-functions.sql),
`UNSAFE_SECURITY_DEFINER`. Reports missing function-level `search_path` or effective
anonymous/PUBLIC EXECUTE, including PostgreSQL's default PUBLIC EXECUTE. An explicitly
set but unsafe path still needs manual review; function bodies and custom-schema
functions are not audited here.

**Repair:** Prefer SECURITY INVOKER where possible. If elevated privileges are necessary,
qualify every referenced object, use a trusted path, revoke default access, and check
the caller inside the function before privileged work. Grant EXECUTE only to required
roles after that review. The example function below is intentionally backend-only:

```sql
ALTER FUNCTION public.read_profile_count() SET search_path = '';
REVOKE ALL ON FUNCTION public.read_profile_count() FROM anon, authenticated, PUBLIC;
-- The function body uses public.profiles, not an unqualified table name.
```

## 7. Views that bypass underlying RLS

**Problem:** A normal view uses the view owner's privileges by default. A view created
by a privileged role can expose all profiles even though `profiles` has RLS enabled.
Ordinary views do not support enabling table RLS directly.

**Check:** [07-owner-views.sql](checks/07-owner-views.sql), `VIEW_BYPASSES_RLS`.
The check follows catalog dependencies through nested views to RLS-protected tables.
It reports potential owner-context access even if the view currently has no client grant.

**Repair:** On PostgreSQL 15+, make every view in the dependency chain use invoker
permissions and grant only the intended access to both views and base relations:

```sql
ALTER VIEW public.profile_export SET (security_invoker = true);
GRANT SELECT ON public.profile_export, public.profiles TO authenticated;
```

On older versions, revoke client access or place the view in an unexposed schema.
Materialized views contain stored results; check 1 flags them separately.

## 8. Public buckets and unrestricted Storage policies

**Problem:** Public bucket downloads bypass object read policies. Private documents
stored there can be retrieved by anyone with the object URL. A literal-true write
policy on `storage.objects` can allow uploading into every bucket; a literal-true
read policy can expose private objects to any role covered by that policy.

**Check:** [08-storage.sql](checks/08-storage.sql), `PUBLIC_STORAGE_BUCKET` and
`UNRESTRICTED_STORAGE_POLICY`. It reviews broad policies applicable to anonymous or
signed-in roles, including inherited roles and `ALL`. A public bucket for intentionally
public assets is valid. Bucket-only predicates, ownership mistakes, complex expressions,
and existing signed URLs require manual review.

**Repair:** Keep sensitive buckets private and scope policies by bucket and ownership.
Use short-lived signed URLs from an authorized caller for private downloads. Changing
a bucket to private does not undo files already downloaded or cached.

```sql
UPDATE storage.buckets SET public = false WHERE id = 'documents';
DROP POLICY open_upload ON storage.objects;
CREATE POLICY own_upload ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (bucket_id = 'documents' AND owner_id = (SELECT auth.uid())::text);
-- Add only if downloads are intended for the uploader:
CREATE POLICY own_download ON storage.objects FOR SELECT TO authenticated
  USING (bucket_id = 'documents' AND owner_id = (SELECT auth.uid())::text);
```

These UPDATE/DDL examples are repairs, not part of the read-only checks. The example
changes bucket metadata only on a disposable local database; manage production Storage
through the supported Dashboard/API workflow.

## Reproduce locally

Requirements: Docker, Node.js/npm (for pinned Supabase CLI 3.6.0), Python 3, Bash, and
standard Unix tools. `psql` runs inside the example's database container, so no host
PostgreSQL installation is needed. The project config was created with `supabase init`.
Ports 55420–55422 must be free. Serialize local Supabase runs with your team's lock.

From `example/`, run:

```bash
../test/run.sh
```

On a Docker host accessed from a container, run from the host-visible repository path
so any CLI mounts refer to paths the daemon can access.

The runner refuses a linked project, stops **only** `rls-checklist-example` with
`supabase stop --no-backup`, starts a fresh local stack, and loads the deliberately
unsafe migration. It compares every finding against `test/expected-broken.txt`, executes
each check with `psql -f` inside a read-only transaction, applies the repair in
`example/fixed/`, and requires every check to return zero rows. It then reintroduces
each security defect in a transaction and requires detection before rolling back.
An EXIT trap stops the dedicated stack and verifies its containers are gone, even
when a test fails. Startup output includes local keys and is kept private.

The fixed migration stays outside `supabase/migrations/` so startup preserves the
broken state for testing. Never deploy this example or link it to a hosted project.
The application fixture contains synthetic data definitions only.

## Sample audit report

See the [sample audit report](sample-report/) for all 12 example findings,
local before/after HTTP evidence, an idempotent repair, and prioritized next steps.
The local runner also replays these requests and checks the committed evidence;
this replay requires curl. It validates the original example repair in a rolled-back
transaction, then applies `sample-report/fix.sql` twice for the HTTP retest.

## References

- [Supabase row-level security](https://supabase.com/docs/guides/database/postgres/row-level-security)
- [Supabase database functions](https://supabase.com/docs/guides/database/functions)
- [Supabase Storage access control](https://supabase.com/docs/guides/storage/security/access-control)
- [Supabase bucket fundamentals](https://supabase.com/docs/guides/storage/buckets/fundamentals)
- [PostgreSQL privilege inquiry functions](https://www.postgresql.org/docs/17/functions-info.html)

Need a review? [Contact me on Upwork](https://www.upwork.com/freelancers/ducta)
