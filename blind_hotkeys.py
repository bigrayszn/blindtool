"""Global blind-tool hotkeys:
  Ctrl+Alt+B  capture clipboard text into the encrypted vault (metadata only)
  Ctrl+Alt+V  blind-paste the last slot into the focused window (clipboard restored)
  Ctrl+Alt+P  panic (clear vault, wipe clipboard, close blind windows)
Prints JSON metadata lines only; appends the same records to hotkeys.log.
"""
import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
BLIND = [sys.executable, os.path.join(TOOL_DIR, 'blind.py')]
VAULT_DIR = os.path.join(TOOL_DIR, 'vault')
LOG = os.path.join(TOOL_DIR, 'hotkeys.log')
CREATE_NO_WINDOW = 0x08000000

user32 = ctypes.windll.user32
MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_NOREPEAT = 0x4000
WM_HOTKEY = 0x0312


class MSG(ctypes.Structure):
    _fields_ = [('hwnd', wintypes.HWND), ('message', wintypes.UINT), ('wParam', wintypes.WPARAM),
                ('lParam', wintypes.LPARAM), ('time', wintypes.DWORD), ('pt', wintypes.POINT)]


user32.RegisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT]
user32.RegisterHotKey.restype = wintypes.BOOL
user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
user32.PeekMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
user32.PeekMessageW.restype = wintypes.BOOL
user32.GetForegroundWindow.restype = wintypes.HWND

p = argparse.ArgumentParser()
p.add_argument('--duration', type=float, default=0.0)
a = p.parse_args()


def emit(rec):
    line = json.dumps(rec, ensure_ascii=False)
    print(line, flush=True)
    try:
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except Exception:
        pass


def run_blind(args, timeout=180):
    try:
        proc = subprocess.run(BLIND + args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        out = proc.stdout.decode('utf-8', errors='replace').strip()
        lines = [ln for ln in out.splitlines() if ln.strip()]
        last = lines[-1] if lines else ''
        return json.loads(last[last.find('{'):last.rfind('}') + 1])
    except Exception as e:
        return {'ok': False, 'error': str(e)[:200]}


def last_slot():
    try:
        with open(os.path.join(VAULT_DIR, '.last_slot'), 'r', encoding='utf-8') as f:
            s = f.read().strip()
        if s:
            return s
    except Exception:
        pass
    r = run_blind(['slots'])
    rows = r.get('slots') or []
    if rows:
        return rows[-1].get('slot')
    return None


def handle(hotkey):
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    if hotkey == 'ctrl+alt+b':
        slot = 'hk_clip_' + time.strftime('%H%M%S')
        r = run_blind(['clip-read', '--slot', slot, '--ttl', '15'])
        emit({'ts': now, 'ok': bool(r.get('ok')), 'event': 'hotkey', 'hotkey': hotkey,
              'action': 'clip-read', 'slot': r.get('slot'), 'chars': r.get('chars'),
              'lines': r.get('lines'), 'sha256': r.get('sha256'), 'error': r.get('error')})
    elif hotkey == 'ctrl+alt+v':
        fg = int(user32.GetForegroundWindow())
        slot = last_slot()
        if not fg or not slot:
            emit({'ts': now, 'ok': False, 'event': 'hotkey', 'hotkey': hotkey,
                  'action': 'paste', 'error': 'no_focused_window' if not fg else 'vault_empty'})
            return
        r = run_blind(['paste', hex(fg), slot, '--wait', '0.2'])
        emit({'ts': now, 'ok': bool(r.get('ok')), 'event': 'hotkey', 'hotkey': hotkey,
              'action': 'paste', 'slot': slot, 'hwnd': hex(fg), 'pasted_chars': r.get('pasted_chars'),
              'clipboard_restored': r.get('clipboard_restored'), 'error': r.get('error')})
    elif hotkey == 'ctrl+alt+p':
        r = run_blind(['panic'])
        emit({'ts': now, 'ok': bool(r.get('ok')), 'event': 'hotkey', 'hotkey': hotkey,
              'action': 'panic', 'slots_cleared': r.get('slots_cleared'),
              'clipboard_cleared': r.get('clipboard_cleared'), 'windows_closed': r.get('windows_closed'),
              'error': r.get('error')})


hotkeys = [('ctrl+alt+b', 1, 0x42), ('ctrl+alt+v', 2, 0x56), ('ctrl+alt+p', 3, 0x50)]
registered = []
for name, hid, vk in hotkeys:
    if user32.RegisterHotKey(None, hid, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, vk):
        registered.append(name)
    else:
        emit({'ok': False, 'event': 'register_failed', 'hotkey': name,
              'winerror': ctypes.get_last_error()})

emit({'ok': len(registered) == len(hotkeys), 'event': 'registered', 'hotkeys': registered})
if len(registered) != len(hotkeys):
    for _, hid, _ in hotkeys:
        user32.UnregisterHotKey(None, hid)
    sys.exit(1)

end = time.time() + a.duration if a.duration and a.duration > 0 else None
msg = MSG()
try:
    while True:
        if end is not None and time.time() >= end:
            break
        while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):  # PM_REMOVE
            if msg.message == WM_HOTKEY:
                hid = int(msg.wParam)
                name = next((n for n, i, _ in hotkeys if i == hid), None)
                if name:
                    handle(name)
        time.sleep(0.015)
finally:
    for _, hid, _ in hotkeys:
        user32.UnregisterHotKey(None, hid)
emit({'ok': True, 'event': 'hotkeys_end', 'duration_s': a.duration})
