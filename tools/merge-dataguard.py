#!/usr/bin/env python3
"""Give every member of a Data Guard group the most cautious XDB use of the group.

A standby's own listener log says nothing about its primary (applications connect to the primary), so on its own a
standby usually reads DEFAULT-ONLY / BLOCK-NOW even when the primary uses XDB. This script takes the summary
sensor's results from all servers, pairs members by the DGGroup column (the part before the '/'), and adds:

  GroupXDBUse  the most cautious XDBUse of any member (IN-USE beats NEW-SINCE-DISCLOSURE beats UNKNOWN beats
               the CONFIRM-OWNER values beats DEFAULT-ONLY)
  GroupAction  the action that goes with GroupXDBUse, for rows whose State is EXPOSED; BLOCK-NOW only when every
               member listed in DG_CONFIG reported and none shows any XDB use. Other rows keep their own Action.
  GroupNote    where the group value came from, and any members that didn't report

Rows without a group (DGGroup '-' or '?') get their own XDBUse and Action, so GroupAction is the column to use.

Input, either:
  a CSV export of the Tanium question (headers named after the columns: XDBUse, Action, State, DGGroup; a
  'Computer Name' column is used when present), or
  raw sensor rows ('|' delimited, 16 fields, optionally with the host name as an extra first field).
Output goes to standard output in the same form, with the three columns added at the end.

Usage:  python3 tools/merge-dataguard.py tanium-export.csv > merged.csv
        python3 tools/merge-dataguard.py --raw rows.txt
"""
import csv
import re
import sys

COLUMNS = ['OracleHome', 'SID', 'Running', 'Version', 'PatchStatus', 'XDBService', 'Dispatchers', 'XDBHttpPorts',
           'ListenerEndpoints', 'Verdict', 'State', 'XDBUse', 'Action', 'Notes', 'Rev', 'DGGroup']

# most cautious first, for deciding whether a group is safe to block
ORDER = ['IN-USE', 'IN-USE(history-unknown)', 'NEW-SINCE-DISCLOSURE', 'UNKNOWN', 'PORT-SET-NO-RECENT-USE',
         'NO-USE-SHORT-LOG', 'DEFAULT-ONLY']
ACTION = {'IN-USE': 'COORDINATE', 'IN-USE(history-unknown)': 'CONFIRM-OWNER', 'NEW-SINCE-DISCLOSURE': 'INVESTIGATE',
          'UNKNOWN': 'REVIEW', 'PORT-SET-NO-RECENT-USE': 'CONFIRM-OWNER', 'NO-USE-SHORT-LOG': 'CONFIRM-OWNER',
          'DEFAULT-ONLY': 'BLOCK-NOW'}


def rank(use):
    key = 'UNKNOWN' if use.startswith('UNKNOWN') else use
    return ORDER.index(key) if key in ORDER else None


def norm(name):
    return re.sub(r'[^a-z0-9]', '', name.lower())


def find(headers, name):
    """Index of the column called name (case and punctuation ignored; 'Sensor[name]' style headers allowed)."""
    want = norm(name)
    for i, h in enumerate(headers):
        if norm(h) == want:
            return i
    for i, h in enumerate(headers):
        if norm(h).endswith(want):
            return i
    return None


def merge(rows, get, host):
    """rows: list of records; get(row, column) reads a column. Returns a list of (GroupXDBUse, GroupAction, GroupNote)."""
    groups = {}
    for i, r in enumerate(rows):
        dg = get(r, 'DGGroup') or '-'
        if dg in ('-', '?') or '/' not in dg:
            continue
        key, member = dg.rsplit('/', 1)
        groups.setdefault(key, []).append((i, member))
    best = {}
    for key, members in groups.items():
        expected = set(re.sub(r'.*\[|\].*', '', key).split(',')) if '[' in key else set()
        seen = {m for _, m in members}
        top = None
        for i, m in members:
            use = get(rows[i], 'XDBUse') or ''
            rk = rank(use)
            if rk is None:
                continue
            if top is None or rk < top[0]:
                top = (rk, use, m, host(rows[i]))
        best[key] = (top, sorted(expected - seen))
    out = []
    for r in rows:
        own_use, own_action, state = get(r, 'XDBUse') or '', get(r, 'Action') or '', get(r, 'State') or ''
        dg = get(r, 'DGGroup') or '-'
        if dg in ('-', '?') or '/' not in dg:
            out.append((own_use, own_action, 'no Data Guard group' if dg == '-' else 'group unknown (spfile not read)'))
            continue
        key = dg.rsplit('/', 1)[0]
        top, missing = best[key]
        if top is None:
            out.append((own_use, own_action, 'no member reported XDB use'))
            continue
        _, use, member, where = top
        note = 'from ' + member + (' on ' + where if where else '')
        action = own_action
        if state == 'EXPOSED':
            action = ACTION.get('UNKNOWN' if use.startswith('UNKNOWN') else use, 'REVIEW')
            if missing and action == 'BLOCK-NOW':
                action = 'CONFIRM-OWNER'
        if missing:
            note += '; not reported: ' + ','.join(missing)
        out.append((use, action, note))
    return out


def main(argv):
    raw = '--raw' in argv
    args = [a for a in argv if a != '--raw']
    text = open(args[0], newline='').read() if args else sys.stdin.read()
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return 0
    if not raw and '|' in lines[0] and find(lines[0].split(','), 'DGGroup') is None:
        raw = True
    if raw:
        rows = []
        for l in lines:
            f = l.split('|')
            if len(f) == len(COLUMNS) + 1:
                rows.append((f[0], f[1:]))
            elif len(f) == len(COLUMNS):
                rows.append(('', f))
            else:
                sys.stderr.write('skipped (expected %d or %d fields): %s\n' % (len(COLUMNS), len(COLUMNS) + 1, l))
        res = merge(rows, lambda r, c: r[1][COLUMNS.index(c)], lambda r: r[0])
        for (h, f), extra in zip(rows, res):
            print('|'.join(([h] if h else []) + f + list(extra)))
        return 0
    table = list(csv.reader(lines))
    headers, body = table[0], table[1:]
    idx = {c: find(headers, c) for c in ('XDBUse', 'Action', 'State', 'DGGroup')}
    missing = [c for c, i in idx.items() if i is None]
    if missing:
        sys.stderr.write('CSV has no column for: %s (headers: %s)\n' % (', '.join(missing), ', '.join(headers)))
        return 2
    hi = find(headers, 'Computer Name')
    res = merge(body, lambda r, c: r[idx[c]] if idx[c] < len(r) else '', lambda r: r[hi] if hi is not None else '')
    w = csv.writer(sys.stdout, lineterminator='\n')
    w.writerow(headers + ['GroupXDBUse', 'GroupAction', 'GroupNote'])
    for r, extra in zip(body, res):
        w.writerow(r + list(extra))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
