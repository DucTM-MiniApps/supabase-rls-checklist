#!/usr/bin/env python3
"""Keep the pasteable UNION ALL query in sync with standalone checks."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
queries = [p.read_text().strip().removesuffix(';') for p in sorted((root / 'checks').glob('[0-9]*.sql'))]
expected = ('SELECT severity, object, problem, fix_hint\nFROM (\n'
            + '\nUNION ALL\n'.join('(' + query + ')' for query in queries)
            + "\n) findings\nORDER BY CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, object, problem;\n")
assert len(queries) == 8, 'Expected eight standalone checks'
assert (root / 'checks/all.sql').read_text() == expected, 'all.sql differs from standalone checks'
print('SQL assembly: 8 standalone queries match all.sql')
