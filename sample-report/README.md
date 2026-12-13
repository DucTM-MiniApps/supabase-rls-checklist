# Sample Supabase access review

## Executive summary

The disposable example has 12 review findings: 9 HIGH and 3 MEDIUM.
One signed-in user can read another user’s private notes through two access paths.
Anyone with the public key can also learn how many profiles exist.
Local repairs block those three demonstrated paths while keeping the caller’s own notes readable.
Other findings need the configuration changes below; this review is not a security certification.

## Scope and method

This is a worked client-delivery example, not a review of a live customer system.
All data is synthetic. Testing uses the dedicated `rls-checklist-example` Supabase local
stack, PostgreSQL 17, Supabase CLI 3.6.0 and curl. No production project is linked or queried.
`test/run.sh` recreates that disposable stack, runs every `checks/*.sql` file in a
read-only transaction, and compares the broken result to `test/expected-broken.txt`.
It seeds two synthetic owners, makes three HTTP requests, verifies the original
example repair in a rolled-back transaction, applies [fix.sql](fix.sql)
twice, checks for zero catalog findings, and replays the same requests. It also removes
each of the three HTTP protections in turn and requires the fixed assertion to fail,
then restores it. Existing SQL mutations cover all eight checklist categories.

Not assessed: application/business logic, Edge Functions, Auth configuration, arbitrary
function bodies or policy expressions, performance, real user workflows, signed URLs,
cache revocation, or penetration testing. Severity is the checklist’s classification,
not a claim that every finding is reachable through HTTP. Actual API exposure and
business intent must be reviewed separately. No paid-service package is represented
as broader than this stated scope.

## Findings

The table is exactly the 12 rows of [the expected baseline](../test/expected-broken.txt),
in its original order. Each evidence link points to the actual pipe-delimited query row
(`severity|object|problem|fix_hint`), including the complete fix hint.
HIGH means a potentially unsafe access path; MEDIUM requires an intent review.
The fixture already revokes anonymous grants on `messages`: broad policies alone do
**not** prove that anonymous callers can delete, update or insert messages.

| ID | Severity | Object | Problem | Impact / qualification | Query evidence | Repair SQL | Retest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F01 | HIGH | `app_data.notes` | `RLS_DISABLED` | Signed-in users can read other users’ notes. | [Row 1](evidence/broken-all.txt#L1): `HIGH / app_data.notes / RLS_DISABLED` | `ALTER TABLE app_data.notes ENABLE ROW LEVEL SECURITY;` and create `own_notes` ([SQL](fix.sql#L5)). | Notes HTTP replay: the other owner’s row becomes zero rows; own-row control succeeds. |
| F02 | HIGH | `public.audit_entries` | `ANON_PRIVILEGES_REVIEW` | Anonymous role has TRUNCATE, REFERENCES and TRIGGER privileges; RLS does not constrain TRUNCATE. These SQL privileges are not a demonstrated REST truncate endpoint. | [Row 2](evidence/broken-all.txt#L2): `HIGH / public.audit_entries / ANON_PRIVILEGES_REVIEW` | `REVOKE ALL ON public.audit_entries FROM anon, PUBLIC;` ([SQL](fix.sql#L21)). | Check 05 returns no anonymous grants on this table. |
| F03 | HIGH | `public.messages / metadata_admin` | `USER_METADATA_AUTHORIZATION` | A signed-in user can claim an admin role through editable user metadata. Catalog finding; no metadata attack was replayed. | [Row 3](evidence/broken-all.txt#L3): `HIGH / public.messages / metadata_admin / USER_METADATA_AUTHORIZATION` | `DROP POLICY IF EXISTS metadata_admin ON public.messages;` and use `own_messages` ([SQL](fix.sql#L15)). | Check 04 returns no metadata-based policy; mutation test detects its return. |
| F04 | HIGH | `public.messages / open_delete` | `ANON_UNRESTRICTED_WRITE` | The anonymous DELETE policy accepts every row. Current fixture revokes anonymous table grants, so anonymous deletion is not demonstrated. | [Row 4](evidence/broken-all.txt#L4): `HIGH / public.messages / open_delete / ANON_UNRESTRICTED_WRITE` | `DROP POLICY IF EXISTS open_delete ON public.messages;` and use `own_messages` ([SQL](fix.sql#L14)). | Check 03 returns no unrestricted write policy. |
| F05 | HIGH | `public.messages / open_insert` | `ANON_UNRESTRICTED_WRITE` | The anonymous INSERT policy accepts every row. Current fixture revokes anonymous table grants, so anonymous insertion is not demonstrated. | [Row 5](evidence/broken-all.txt#L5): `HIGH / public.messages / open_insert / ANON_UNRESTRICTED_WRITE` | `DROP POLICY IF EXISTS open_insert ON public.messages;` and use `own_messages` ([SQL](fix.sql#L12)). | Check 03 returns no unrestricted write policy. |
| F06 | HIGH | `public.messages / open_update` | `ANON_UNRESTRICTED_WRITE` | PUBLIC UPDATE accepts every old and new row. Anonymous access still lacks grants; this is also applicable to signed-in users if SELECT policies make rows visible. | [Row 6](evidence/broken-all.txt#L6): `HIGH / public.messages / open_update / ANON_UNRESTRICTED_WRITE` | `DROP POLICY IF EXISTS open_update ON public.messages;` and use `own_messages` with ownership on both predicates ([SQL](fix.sql#L13)). | Check 03 returns no unrestricted write policy; old/new predicate mutations are detected. |
| F07 | HIGH | `public.profile_export` | `VIEW_BYPASSES_RLS` | A privileged-owner view exposes both synthetic users’ private notes to one signed-in user. | [Row 7](evidence/broken-all.txt#L7): `HIGH / public.profile_export / VIEW_BYPASSES_RLS` | `ALTER VIEW public.profile_export SET (security_invoker = true);` ([SQL](fix.sql#L27)). | View HTTP replay: the other owner’s profile becomes zero rows; own-row control succeeds. |
| F08 | HIGH | `public.read_profile_count()` | `UNSAFE_SECURITY_DEFINER` | An owner-privileged RPC has no fixed search path and is callable anonymously. The replay reveals the number of profiles, not their contents. | [Row 8](evidence/broken-all.txt#L8): `HIGH / public.read_profile_count() / UNSAFE_SECURITY_DEFINER` | `ALTER FUNCTION public.read_profile_count() SET search_path = '';` and revoke client EXECUTE ([SQL](fix.sql#L24)). | Anonymous RPC HTTP replay: count 2 becomes HTTP 401 / 42501. |
| F09 | HIGH | `storage.objects / open_upload` | `UNRESTRICTED_STORAGE_POLICY` | Signed-in uploads are not restricted by bucket or owner. Catalog finding; no file upload was replayed. | [Row 9](evidence/broken-all.txt#L9): `HIGH / storage.objects / open_upload / UNRESTRICTED_STORAGE_POLICY` | `DROP POLICY IF EXISTS open_upload ON storage.objects;` and create `own_upload` requiring bucket and owner ([SQL](fix.sql#L31)). | Check 08 returns no unrestricted policy; mutation test detects its return. |
| F10 | MEDIUM | `public.profiles` | `RLS_NO_POLICIES` | RLS is on but no read policy exists: ordinary clients cannot read their own profile. This is an availability/intent review, not a demonstrated leak through the base table. | [Row 10](evidence/broken-all.txt#L10): `MEDIUM / public.profiles / RLS_NO_POLICIES` | Create owner-only `own_profile` ([SQL](fix.sql#L8)). | Check 02 returns no finding; fixed invoker-view request can read the caller’s profile. |
| F11 | MEDIUM | `public.ticket_number` | `ANON_PRIVILEGES_REVIEW` | Anonymous callers have sequence USAGE; review whether consuming numbers is intended. No sequence HTTP endpoint was demonstrated. | [Row 11](evidence/broken-all.txt#L11): `MEDIUM / public.ticket_number / ANON_PRIVILEGES_REVIEW` | `REVOKE ALL ON SEQUENCE public.ticket_number FROM anon, PUBLIC;` ([SQL](fix.sql#L22)). | Check 05 returns no anonymous sequence grant. |
| F12 | MEDIUM | `storage.buckets / documents` | `PUBLIC_STORAGE_BUCKET` | The documents bucket is public: object download URLs bypass read policies. No actual stored document was downloaded in this fixture. | [Row 12](evidence/broken-all.txt#L12): `MEDIUM / storage.buckets / documents / PUBLIC_STORAGE_BUCKET` | `UPDATE storage.buckets SET public = false WHERE id = 'documents';` ([SQL](fix.sql#L30)). | Check 08 returns no public bucket; downloaded/cached copies are outside this repair. |

The complete repair also removes the old permissive policies before installing
`own_messages` for signed-in owners. Adding another permissive policy alongside the
old ones would leave the broad access path open. The RPC becomes backend-only; any
application that legitimately calls it needs a separately reviewed authorization rule.
The upload repair permits only a caller’s own objects in `documents`; it does not add
a download policy. Authorized downloads need a separately designed policy or signed-URL flow.

## Reproduced HIGH access paths

[Broken HTTP transcript](evidence/broken-http.txt) and
[fixed HTTP transcript](evidence/fixed-http.txt) contain actual curl responses,
HTTP status, method, path and schema header. Both use the **default local anon key**
as `apikey`. The RPC uses it as the bearer token too. Notes and view requests use an
additional synthetic signed-in user token, omitted from evidence. No real credentials
or user sessions are published. The test creates this account locally and seeds two
owners directly in the disposable database; these are setup operations, not attacks.

| Finding | Request | Before repair | After repair |
| --- | --- | --- | --- |
| F01 | `GET /rest/v1/notes?select=id,body&id=eq.2`, `Accept-Profile: app_data`, signed-in bearer | HTTP 200; other owner’s note | HTTP 200; `[]` (zero unauthorized rows) |
| F07 | `GET /rest/v1/profile_export?select=private_note&private_note=eq.Other%20synthetic%20note`, signed-in bearer | HTTP 200; other owner’s profile | HTTP 200; `[]` (zero unauthorized rows) |
| F08 | `POST /rest/v1/rpc/read_profile_count`, body `{}`, anonymous bearer | HTTP 200; `2` | HTTP 401; SQLSTATE `42501`, permission denied |

Separate successful own-row control requests after repair guard against accidentally denying all access.
These observations demonstrate two cross-user reads and one anonymous metadata leak;
they do not demonstrate anonymous message deletion or a full database takeover.
The RPC’s search-path issue is separately repaired but was not exploited over HTTP.

## Replay and evidence

Requirements and port/lock notes are in the [root README](../README.md#reproduce-locally).
The runner destroys only this dedicated local example and always stops its stack on exit.
Do not run it on a linked project. From the repository root:

```bash
./test/run.sh
```

On a remote Docker daemon, use the host-visible repository path. curl must be able to
reach `http://127.0.0.1:55421`. No hosted endpoint can be selected by the replay script.
[Test code](../test/reproduce.py) passes curl credentials over stdin rather than argv;
private Auth/startup/status output stays in a temporary directory that the runner removes.

- [Broken catalog output](evidence/broken-all.txt): exactly 12 rows, byte-compared to the baseline.
- [Fixed catalog output](evidence/fixed-all.txt): an intentionally empty file, meaning zero rows.
- [Broken HTTP output](evidence/broken-http.txt) and [fixed HTTP output](evidence/fixed-http.txt): three assertions each.
- [Test summary](evidence/test-summary.txt): captured real test run and cleanup summary.

Normal runs compare live query and HTTP output with the committed evidence. To refresh
these four transcript files after an intentional fixture change, run
`RECORD_EVIDENCE=1 ./test/run.sh`, review the diff, then run normally again.
The test also checks that the 12 finding identifiers/severities/objects match the report.
A zero-row checklist result covers only these checks and this point-in-time example.

## Recommended next steps

1. First contain demonstrated disclosure: secure notes and the view, and revoke public
   RPC execution. Test with two distinct signed-in owners and anonymous requests.
2. Remove the unused anonymous table/sequence grants, broad message policies and editable
   metadata authorization. For a real app, agree on intended roles before applying changes;
   validate both allowed and denied insert/update/delete paths.
3. Make sensitive buckets private and scope uploads. Review authorized downloads, existing
   signed URLs and any previously downloaded/cached files; a policy change cannot recall them.
4. Restore owner-only profile reads and verify the real application’s expected workflows.
5. Have a reviewer inspect the patch, rerun the checklist and authorization tests on staging,
   and arrange a controlled production rollout with backups. Separately review the excluded
   app, Auth and Edge Function surfaces, API exposure and privileges on future objects.
