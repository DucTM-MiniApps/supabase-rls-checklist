#!/usr/bin/env python3
"""Replay three real access paths on the disposable local example using curl."""
import base64
import json
from pathlib import Path
import secrets
import subprocess
import sys

phase, work_dir = sys.argv[1:3]
assert phase in ('broken', 'fixed')
work = Path(work_dir)
status = json.loads((work / 'status.json').read_text())
base = status['API_URL']
assert base == 'http://127.0.0.1:55421', 'Refusing a non-example endpoint'
anon = status['ANON_KEY']
claims = json.loads(base64.urlsafe_b64decode(anon.split('.')[1] + '=='))
assert claims['iss'] == 'supabase-demo' and claims['role'] == 'anon'
db = 'supabase_db_rls-checklist-example'


def sql(statement):
    return subprocess.check_output(
        ['docker', 'exec', '-i', db, 'psql', '-X', '-qAt', '-v', 'ON_ERROR_STOP=1',
         '-U', 'postgres', '-d', 'postgres', '-f', '-'],
        input=statement, text=True).strip()


def request(path, token, *, method='GET', data=None, schema=None):
    # Keep credentials off the process command line and out of committed evidence.
    config = [f'url = "{base}{path}"', f'request = "{method}"',
              f'header = "apikey: {anon}"', f'header = "Authorization: Bearer {token}"',
              'header = "Content-Type: application/json"', 'silent', 'show-error',
              'max-time = 20', 'write-out = "\\n%{http_code}"']
    if schema:
        config.append(f'header = "Accept-Profile: {schema}"')
    if data is not None:
        config.append('data = ' + json.dumps(json.dumps(data)))
    output = subprocess.check_output(['curl', '--config', '-'],
                                     input='\n'.join(config), text=True)
    body, code = output.rsplit('\n', 1)
    return int(code), json.loads(body)


if phase == 'broken':
    # Synthetic local account; do not log its credentials, address or access token.
    address = 'audit-user' + chr(64) + 'example.invalid'
    code, account = request('/auth/v1/signup', anon, method='POST',
                            data={'email': address, 'password': secrets.token_urlsafe(24)})
    assert code == 200 and account.get('access_token'), 'Local fixture signup failed'
    state = {'token': account['access_token'], 'user_id': account['user']['id']}
    state_file = work / 'account.json'
    state_file.touch(mode=0o600)
    state_file.write_text(json.dumps(state))
    owner = state['user_id']
    # UUID originates from local Auth; validate before using it as a SQL literal.
    import uuid
    owner = str(uuid.UUID(owner))
    other = '00000000-0000-4000-8000-000000000002'
    sql(f"""
    INSERT INTO public.profiles VALUES
      ('{owner}', 'Own synthetic note'), ('{other}', 'Other synthetic note');
    INSERT INTO app_data.notes VALUES
      (1, '{owner}', 'Own synthetic note'), (2, '{other}', 'Other synthetic note');
    NOTIFY pgrst, 'reload schema';
    """)
else:
    state = json.loads((work / 'account.json').read_text())

print(f'Phase: {phase}; disposable Supabase local; API: {base}')
print('Client: curl --config - (credentials provided on stdin)')
print(f'apikey: {anon}')
print('Anon key verified: default local JWT, iss=supabase-demo, role=anon')
print('Signed-in requests use a synthetic local user; its access token is omitted.')
selected = sys.argv[3] if len(sys.argv) > 3 else None
for boundary, path, schema in [
    ('notes', '/rest/v1/notes?select=id,body&id=eq.2', 'app_data'),
    ('view', '/rest/v1/profile_export?select=private_note&private_note=eq.Other%20synthetic%20note', None),
    ('rpc', '/rest/v1/rpc/read_profile_count', None),
]:
    if selected and selected != boundary:
        continue
    token = anon if boundary == 'rpc' else state['token']
    method = 'POST' if boundary == 'rpc' else 'GET'
    code, body = request(path, token, method=method,
                         data={} if boundary == 'rpc' else None, schema=schema)
    print(f'{boundary}: {method} {path}')
    print('Authorization: Bearer ' + ('<default local anon key above>' if boundary == 'rpc'
                                      else '<synthetic local user token omitted>'))
    if schema:
        print(f'Accept-Profile: {schema}')
    if boundary == 'rpc':
        print('Request body: {}')
    print(f'HTTP {code}')
    print(json.dumps(body, sort_keys=True, separators=(',', ':')))
    if boundary == 'rpc':
        if phase == 'broken':
            assert code == 200 and body == 2, f'{boundary}: expected anonymous count of both profiles'
        else:
            assert code == 401 and body.get('code') == '42501', f'{boundary}: expected permission denied'
    else:
        expected = ([{'id': 2, 'body': 'Other synthetic note'}] if boundary == 'notes' else
                    [{'private_note': 'Other synthetic note'}])
        if phase == 'fixed':
            expected = []
        assert code == 200 and body == expected, f'{boundary}: expected only intended rows for {phase}'
        if phase == 'fixed':
            own_path = ('/rest/v1/notes?select=id,body&id=eq.1' if boundary == 'notes' else
                        '/rest/v1/profile_export?select=private_note&private_note=eq.Own%20synthetic%20note')
            own_code, own_body = request(own_path, token, schema=schema)
            own_expected = ([{'id': 1, 'body': 'Own synthetic note'}] if boundary == 'notes' else
                            [{'private_note': 'Own synthetic note'}])
            print(f'Owner control: GET {own_path}')
            print(f'HTTP {own_code}')
            print(json.dumps(own_body, sort_keys=True, separators=(',', ':')))
            assert own_code == 200 and own_body == own_expected, f'{boundary}: own-row access lost'
    print(f'PASS: {boundary} {phase}')
