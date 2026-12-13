#!/usr/bin/env python3
"""Keep the public report's twelve findings aligned with the checked baseline."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
expected = [line.split('|')[:3] for line in (root / 'test/expected-broken.txt').read_text().splitlines()]
report = (root / 'sample-report/README.md').read_text()
rows = [line.split('|')[1:] for line in report.splitlines()
        if line.startswith('| F') and (' | HIGH | ' in line or ' | MEDIUM | ' in line)]
actual = [[cell.strip().strip('`') for cell in row[1:4]] for row in rows]
assert len(rows) == 12 and actual == expected, 'Report findings differ from expected-broken.txt'
summary = report.split('## Executive summary\n\n')[1].split('\n\n')[0].splitlines()
assert len(summary) <= 5, 'Executive summary exceeds five lines'
assert '9 HIGH and 3 MEDIUM' in summary[0]
print('Report: 12/12 findings match baseline; executive summary is 5 lines')
