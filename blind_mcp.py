"""blindtool-core: MCP stdio server for Blindtool.

Wrapper around blind.py. Every tool call returns Blindtool's JSON reply,
which is metadata only (counts, lengths, hashes, flags). Raw private text is
never returned. Actions that need approval open the Blindtool approval dialog
and wait up to the timeout (default 600 seconds).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BLIND = os.path.join(HERE, 'blind.py')
PY = sys.executable or 'python'


def _s(name, desc, props=None, required=None):
    return {
        'name': name,
        'description': desc,
        'inputSchema': {
            'type': 'object',
            'properties': props or {},
            'required': required or [],
        },
    }


STR = {'type': 'string'}
NUM = {'type': 'number'}
INT = {'type': 'integer'}

TOOLS = [
    _s('windows', 'List visible windows with hwnd and title (metadata only).',
       {'title': {**STR, 'description': 'regex filter on title'}}),
    _s('read_file', 'Read a file into an encrypted Blindtool slot. Returns metadata only.',
       {'path': STR, 'slot': STR, 'ttl': NUM, 'reader': STR, 'label': STR},
       ['path', 'slot']),
    _s('read_window', 'Read window/control text into a Blindtool slot. Returns metadata only.',
       {'hwnd': STR, 'slot': STR, 'type': STR, 'aid': STR, 'index': INT, 'ttl': NUM},
       ['hwnd', 'slot']),
    _s('stats', 'Numeric statistics of a slot (counts only).', {'slot': STR}, ['slot']),
    _s('compare', 'Compare two slots or @clip / @file:PATH. Returns match flag and hashes.',
       {'a': STR, 'b': STR, 'norm': {**STR, 'description': 'newline, strip, trimlines, or raw'}},
       ['a', 'b']),
    _s('slots', 'List vault slots with metadata only.'),
    _s('prune', 'Delete expired slots.'),
    _s('snapshot', 'Save an encrypted snapshot of a slot (undo point).',
       {'slot': STR, 'name': STR, 'label': STR}, ['slot']),
    _s('snapshots', 'List snapshots with metadata only.'),
    _s('clip_read', 'Save current clipboard text into a slot. Returns metadata only.',
       {'slot': STR, 'ttl': NUM}, ['slot']),
    _s('clip_verify', 'Compare the current clipboard against a slot.', {'slot': STR}, ['slot']),
    _s('clip_restore', 'Put a saved clipboard slot back onto the clipboard (verified).',
       {'slot': STR}, ['slot']),
    _s('guard_set', 'Snapshot a window as a guard. Stops input if the window changes.',
       {'name': STR, 'hwnd': STR, 'expect_title': STR}, ['name', 'hwnd']),
    _s('guard_check', 'Check that a window still matches its guard snapshot.', {'name': STR}, ['name']),
    _s('guard_clear', 'Delete a guard, or * for all.', {'name': STR}, ['name']),
    _s('paste', 'Paste a slot into a window with guard, approval, readback verify, and clipboard restore.',
       {'hwnd': STR, 'slot': STR, 'guard': STR, 'verify_type': STR, 'verify_norm': STR,
        'approve': {**STR, 'description': 'message for the user approval dialog'}, 'timeout': NUM},
       ['hwnd', 'slot', 'approve']),
    _s('restore', 'Restore a snapshot to a slot, file, or window (hash-verified). Needs approval.',
       {'name': STR, 'to_slot': STR, 'to_file': STR, 'approve': STR, 'timeout': NUM},
       ['name', 'approve']),
    _s('audit', 'Show the last N metadata-only audit records.', {'tail': INT}),
]


def _run(args, timeout=None):
    cmd = [PY, BLIND] + [str(a) for a in args]
    try:
        p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'blindtool_timeout'}
    out = (p.stdout or '').strip()
    err = (p.stderr or '').strip()
    data = None
    for line in reversed(out.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            break
        except Exception:
            continue
    if data is None:
        return {'ok': False, 'error': 'blindtool_no_json', 'exit': p.returncode,
                'stderr_tail': err[-300:]}
    if p.returncode != 0 and isinstance(data, dict):
        data.setdefault('exit', p.returncode)
    return data


def _call(name, a):
    a = a or {}
    if name == 'windows':
        args = ['windows']
        if a.get('title'):
            args += ['--title', a['title']]
        return _run(args)
    if name == 'read_file':
        args = ['read-file', a['path'], '--slot', a['slot']]
        for k, flag in (('ttl', '--ttl'), ('reader', '--reader'), ('label', '--label')):
            if a.get(k) is not None:
                args += [flag, a[k]]
        return _run(args)
    if name == 'read_window':
        args = ['read-window', a['hwnd'], '--slot', a['slot']]
        for k, flag in (('type', '--type'), ('aid', '--aid'), ('index', '--index'), ('ttl', '--ttl')):
            if a.get(k) is not None:
                args += [flag, a[k]]
        return _run(args)
    if name == 'stats':
        return _run(['stats', a['slot']])
    if name == 'compare':
        args = ['compare', a['a'], a['b']]
        if a.get('norm'):
            args += ['--norm', a['norm']]
        return _run(args)
    if name == 'slots':
        return _run(['slots'])
    if name == 'prune':
        return _run(['prune'])
    if name == 'snapshot':
        args = ['snapshot', a['slot']]
        if a.get('name'):
            args += ['--name', a['name']]
        if a.get('label'):
            args += ['--label', a['label']]
        return _run(args)
    if name == 'snapshots':
        return _run(['snapshots'])
    if name == 'clip_read':
        args = ['clip-read', '--slot', a['slot']]
        if a.get('ttl') is not None:
            args += ['--ttl', a['ttl']]
        return _run(args)
    if name == 'clip_verify':
        return _run(['clip-verify', a['slot']])
    if name == 'clip_restore':
        return _run(['clip-restore', a['slot']])
    if name == 'guard_set':
        args = ['guard-set', a['name'], a['hwnd']]
        if a.get('expect_title'):
            args += ['--expect-title', a['expect_title']]
        return _run(args)
    if name == 'guard_check':
        return _run(['guard-check', a['name']])
    if name == 'guard_clear':
        return _run(['guard-clear', a['name']])
    if name == 'paste':
        args = ['paste', a['hwnd'], a['slot'], '--approve', a['approve'],
                '--approve-timeout', a.get('timeout', 600)]
        if a.get('guard'):
            args += ['--guard', a['guard']]
        if a.get('verify_type'):
            args += ['--verify-type', a['verify_type']]
        if a.get('verify_norm'):
            args += ['--verify-norm', a['verify_norm']]
        return _run(args, timeout=float(a.get('timeout', 600)) + 60)
    if name == 'restore':
        args = ['restore', a['name'], '--approve', a['approve'],
                '--approve-timeout', a.get('timeout', 600)]
        dests = [k for k in ('to_slot', 'to_file') if a.get(k)]
        if len(dests) != 1:
            return {'ok': False, 'error': 'need_one_of_to_slot_or_to_file'}
        args += ['--' + dests[0].replace('_', '-'), a[dests[0]]]
        return _run(args, timeout=float(a.get('timeout', 600)) + 60)
    if name == 'audit':
        return _run(['audit', '--tail', a.get('tail', 10)])
    return {'ok': False, 'error': 'unknown_tool'}


def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def main():
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            q = json.loads(line)
        except Exception:
            continue
        if q.get('id') is None:
            continue
        rid = q['id']
        method = q.get('method', '')
        params = q.get('params') or {}
        reply = {'jsonrpc': '2.0', 'id': rid}
        if method == 'initialize':
            reply['result'] = {
                'protocolVersion': params.get('protocolVersion', '2024-11-05'),
                'capabilities': {'tools': {}},
                'serverInfo': {'name': 'blindtool-core', 'version': '1.0'},
                'instructions': 'Use blindtool-core for private text. Results are metadata only; '
                                'raw text is never returned. Pasting or restoring opens a user '
                                'approval dialog; wait for the user click. Check verified/match '
                                'flags before you report success.',
            }
        elif method == 'ping':
            reply['result'] = {}
        elif method == 'tools/list':
            reply['result'] = {'tools': TOOLS}
        elif method == 'tools/call':
            try:
                res = _call(params.get('name', ''), params.get('arguments') or {})
                text = json.dumps(res, ensure_ascii=False)
                if len(text) > 6000:
                    text = text[:6000] + '...'
                reply['result'] = {'content': [{'type': 'text', 'text': text}], 'isError': False}
            except Exception as e:
                reply['result'] = {'content': [{'type': 'text', 'text': 'error: ' + str(e)[:200]}],
                                   'isError': True}
        else:
            reply['error'] = {'code': -32601, 'message': 'method not found'}
        send(reply)


if __name__ == '__main__':
    main()
