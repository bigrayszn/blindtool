#!/usr/bin/env python
"""blind.py - privacy-preserving ("blind") access tool.

The tool reads, compares, masks, copies and pastes text on your behalf.
Raw text only lives inside this process and in a DPAPI-encrypted vault;
every command prints metadata only (lengths, hashes, counts, pass/fail).
The only command that prints text-shaped data is `mask`, which returns
irreversible gibberish.

Usage:  python blind.py <command> --help
"""
import argparse
import base64
import ctypes
import difflib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from ctypes import wintypes

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
PS1 = os.path.join(TOOL_DIR, 'uia_ops.ps1')
VAULT_DIR = os.path.join(TOOL_DIR, 'vault')
SNAPSHOTS_DIR = os.path.join(TOOL_DIR, 'snapshots')
GUARDS_DIR = os.path.join(TOOL_DIR, 'guards')
AUDIT_PATH = os.path.join(TOOL_DIR, 'audit.log')
CREATE_NO_WINDOW = 0x08000000

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
try:
    user32.SetProcessDPIAware()
except Exception:
    pass

# ----------------------------------------------------------------------------
# Win32 signatures
# ----------------------------------------------------------------------------
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsIconic.argtypes = [wintypes.HWND]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.BringWindowToTop.argtypes = [wintypes.HWND]
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
user32.GetAsyncKeyState.restype = ctypes.c_short


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]


class _INPUTUNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


user32.SendInput.argtypes = [wintypes.UINT, ctypes.c_void_p, ctypes.c_int]
user32.SendInput.restype = wintypes.UINT

VK = {
    'CTRL': 0x11, 'CONTROL': 0x11, 'SHIFT': 0x10, 'ALT': 0x12, 'MENU': 0x12,
    'ENTER': 0x0D, 'RETURN': 0x0D, 'TAB': 0x09, 'ESC': 0x1B, 'ESCAPE': 0x1B,
    'SPACE': 0x20, 'BACKSPACE': 0x08, 'BS': 0x08, 'DEL': 0x2E, 'DELETE': 0x2E,
    'HOME': 0x24, 'END': 0x23, 'LEFT': 0x25, 'RIGHT': 0x27, 'UP': 0x26, 'DOWN': 0x28,
    'PGUP': 0x21, 'PGDN': 0x22, 'F4': 0x73, 'F5': 0x74, 'F6': 0x75,
}


# ----------------------------------------------------------------------------
# DPAPI encrypted vault
# ----------------------------------------------------------------------------
class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
kernel32.LocalFree.restype = wintypes.HLOCAL
crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.c_void_p,
                                     ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.POINTER(DATA_BLOB)]
crypt32.CryptProtectData.restype = wintypes.BOOL
crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                                       ctypes.POINTER(DATA_BLOB)]
crypt32.CryptUnprotectData.restype = wintypes.BOOL


def dpapi_protect(data: bytes) -> bytes:
    buf = ctypes.create_string_buffer(data, max(len(data), 1))
    inb = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    outb = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(outb)):
        raise OSError('CryptProtectData failed: %d' % ctypes.get_last_error())
    try:
        return ctypes.string_at(outb.pbData, outb.cbData)
    finally:
        kernel32.LocalFree(outb.pbData)


def dpapi_unprotect(data: bytes) -> bytes:
    buf = ctypes.create_string_buffer(data, max(len(data), 1))
    inb = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    outb = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(outb)):
        raise OSError('CryptUnprotectData failed: %d' % ctypes.get_last_error())
    try:
        return ctypes.string_at(outb.pbData, outb.cbData)
    finally:
        kernel32.LocalFree(outb.pbData)


SLOT_RE = re.compile(r'^[A-Za-z0-9_.\-]{1,64}$')


def _slot_path(slot: str) -> str:
    if not SLOT_RE.match(slot):
        raise ValueError('invalid slot name (allowed: letters, digits, _ . -)')
    return os.path.join(VAULT_DIR, slot + '.bin')


def _next_slot() -> str:
    os.makedirs(VAULT_DIR, exist_ok=True)
    mx = 0
    for fn in os.listdir(VAULT_DIR):
        m = re.match(r'^s(\d+)\.bin$', fn)
        if m:
            mx = max(mx, int(m.group(1)))
    return 's%d' % (mx + 1)


def _meta_path(slot: str) -> str:
    return os.path.join(VAULT_DIR, slot + '.meta.json')


kernel32.GetTickCount64.restype = ctypes.c_ulonglong


def boot_id() -> int:
    """Stable id for the current Windows boot session (seconds)."""
    try:
        return int(round(time.time() - kernel32.GetTickCount64() / 1000.0))
    except Exception:
        return 0


def clean_label(label):
    if not label:
        return None
    s = re.sub(r'[\r\n\t]+', ' ', str(label)).strip()[:80]
    return s or None


def save_slot(text: str, slot: str = None, ttl_minutes=None, label=None) -> str:
    os.makedirs(VAULT_DIR, exist_ok=True)
    if not slot:
        slot = _next_slot()
    blob = dpapi_protect(text.encode('utf-8'))
    path = _slot_path(slot)
    tmp = path + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(blob)
    os.replace(tmp, path)
    meta = {'created': time.time(), 'boot': boot_id()}
    if ttl_minutes:
        meta['expires'] = time.time() + float(ttl_minutes) * 60.0
        meta['ttl_minutes'] = float(ttl_minutes)
    lbl = clean_label(label)
    if lbl:
        meta['label'] = lbl
    try:
        with open(_meta_path(slot), 'w', encoding='utf-8') as f:
            json.dump(meta, f)
        with open(os.path.join(VAULT_DIR, '.last_slot'), 'w', encoding='utf-8') as f:
            f.write(slot)
    except Exception:
        pass
    return slot


def _expire_slot(slot: str):
    for p in (_slot_path(slot), _meta_path(slot)):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


def load_slot(slot: str) -> str:
    path = _slot_path(slot)
    if not os.path.exists(path):
        raise FileNotFoundError('slot not found: ' + slot)
    mpath = _meta_path(slot)
    if os.path.exists(mpath):
        meta = None
        try:
            with open(mpath, 'r', encoding='utf-8') as f:
                meta = json.load(f)
        except Exception:
            meta = None
        if meta:
            if meta.get('boot') and meta.get('boot') != boot_id():
                _expire_slot(slot)
                raise RuntimeError('slot_expired_reboot')
            if meta.get('expires') and time.time() > meta['expires']:
                _expire_slot(slot)
                raise RuntimeError('slot_expired')
    with open(path, 'rb') as f:
        blob = f.read()
    return dpapi_unprotect(blob).decode('utf-8')


def slot_meta(slot: str) -> dict:
    mpath = _meta_path(slot)
    if os.path.exists(mpath):
        try:
            with open(mpath, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _last_slot() -> str:
    p = os.path.join(VAULT_DIR, '.last_slot')
    try:
        with open(p, 'r', encoding='utf-8') as f:
            s = f.read().strip()
        if s:
            return s
    except Exception:
        pass
    slots = [fn[:-4] for fn in os.listdir(VAULT_DIR) if fn.endswith('.bin')]
    if not slots:
        raise RuntimeError('vault_empty')
    return slots[-1]


# ----------------------------------------------------------------------------
# Audit log (metadata only)
# ----------------------------------------------------------------------------
AUDIT_KEEP = ('ok', 'error', 'slot', 'parent', 'match', 'verified', 'chars', 'lines',
              'nonempty_lines', 'utf8_bytes', 'sha256', 'email_tokens', 'guard', 'hwnd',
              'at', 'written_chars', 'clipboard_chars', 'clipboard_seq', 'pasted_chars',
              'changed', 'count', 'elapsed_s', 'steps_run', 'steps_total', 'failed_step',
              'snapshot', 'restored_to', 'approved', 'clipboard_restored', 'request_id',
              'mode', 'reader', 'label', 'ttl', 'duplicate_occurrences', 'valid_looking',
              'malformed', 'pre_snapshot', 'slots_cleared', 'snapshots_cleared',
              'guards_cleared', 'windows_closed', 'clipboard_cleared')


def audit_write(cmd: str, res: dict):
    try:
        rec = {'ts': time.strftime('%Y-%m-%d %H:%M:%S'), 'cmd': cmd, 'ok': bool(res.get('ok'))}
        for k in AUDIT_KEEP:
            v = res.get(k)
            if v is None or isinstance(v, (dict, list)):
                continue
            if isinstance(v, str) and len(v) > 200:
                v = v[:200]
            rec[k] = v
        if 'count' in res and 'count' not in rec and isinstance(res['count'], int):
            rec['count'] = res['count']
        line = json.dumps(rec, ensure_ascii=False)
        with open(AUDIT_PATH, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except Exception:
        pass


# ----------------------------------------------------------------------------
# Text helpers (never print raw text)
# ----------------------------------------------------------------------------
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')


def canon(text: str, mode: str = 'newline') -> str:
    if mode == 'raw':
        return text
    t = text.replace('\r\n', '\n').replace('\r', '\n')
    if mode == 'strip':
        return t.strip()
    if mode == 'trimlines':
        return '\n'.join(line.rstrip() for line in t.split('\n')).strip()
    return t


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def text_meta(text: str) -> dict:
    c = canon(text)
    crlf = text.count('\r\n')
    lf = text.count('\n')
    cr = text.count('\r')
    lines = c.split('\n')
    nonempty = [l for l in lines if l.strip()]
    return {
        'chars': len(text),
        'utf8_bytes': len(text.encode('utf-8')),
        'lines': len(lines),
        'nonempty_lines': len(nonempty),
        'newline_breakdown': {'crlf': crlf, 'lf_only': lf - crlf, 'cr_only': cr - crlf},
        'sha256': sha256_hex(c),
        'sha256_raw': sha256_hex(text),
    }


def decode_bytes(data: bytes, encoding: str = 'auto'):
    if encoding and encoding != 'auto':
        return data.decode(encoding), encoding
    if data.startswith(b'\xef\xbb\xbf'):
        return data.decode('utf-8-sig'), 'utf-8-sig'
    if data.startswith(b'\xff\xfe'):
        return data.decode('utf-16'), 'utf-16-le-bom'
    if data.startswith(b'\xfe\xff'):
        return data.decode('utf-16'), 'utf-16-be-bom'
    try:
        return data.decode('utf-8'), 'utf-8'
    except UnicodeDecodeError:
        return data.decode('latin-1'), 'latin-1-fallback'


def read_file_text(path: str, encoding: str = 'auto'):
    with open(path, 'rb') as f:
        data = f.read()
    text, enc = decode_bytes(data, encoding)
    return text, enc, len(data)


# ----------------------------------------------------------------------------
# Clipboard (real content stays in-process)
# ----------------------------------------------------------------------------
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.restype = wintypes.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE
user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
user32.SetClipboardData.restype = wintypes.HANDLE
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalUnlock.restype = wintypes.BOOL
kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalSize.restype = ctypes.c_size_t
kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalFree.restype = wintypes.HGLOBAL


def clip_seq() -> int:
    return int(user32.GetClipboardSequenceNumber())


def _open_clip():
    for _ in range(25):
        if user32.OpenClipboard(None):
            return True
        time.sleep(0.03)
    return False


def clip_read_text():
    if not _open_clip():
        raise RuntimeError('clipboard_busy')
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            raise RuntimeError('no_text_on_clipboard')
        h = user32.GetClipboardData(CF_UNICODETEXT)
        if not h:
            raise RuntimeError('no_text_on_clipboard')
        ptr = kernel32.GlobalLock(h)
        if not ptr:
            raise RuntimeError('GlobalLock_failed')
        try:
            size = int(kernel32.GlobalSize(h))
            raw = ctypes.string_at(ptr, size)
        finally:
            kernel32.GlobalUnlock(h)
        text = raw.decode('utf-16-le', errors='replace')
        z = text.find('\x00')
        if z >= 0:
            text = text[:z]
        return text
    finally:
        user32.CloseClipboard()


def clip_write_text(text: str):
    data = text.encode('utf-16-le') + b'\x00\x00'
    if not _open_clip():
        raise RuntimeError('clipboard_busy')
    try:
        if not user32.EmptyClipboard():
            raise RuntimeError('EmptyClipboard_failed')
        h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not h:
            raise RuntimeError('GlobalAlloc_failed')
        ptr = kernel32.GlobalLock(h)
        if not ptr:
            kernel32.GlobalFree(h)
            raise RuntimeError('GlobalLock_failed')
        ctypes.memmove(ptr, data, len(data))
        kernel32.GlobalUnlock(h)
        if not user32.SetClipboardData(CF_UNICODETEXT, h):
            kernel32.GlobalFree(h)
            raise RuntimeError('SetClipboardData_failed')
    finally:
        user32.CloseClipboard()


def clip_clear() -> bool:
    if not _open_clip():
        return False
    try:
        return bool(user32.EmptyClipboard())
    finally:
        user32.CloseClipboard()


# ----------------------------------------------------------------------------
# Keyboard / mouse / focus
# ----------------------------------------------------------------------------
def hwnd_int(h) -> int:
    return int(h, 16) if isinstance(h, str) and h.lower().startswith('0x') else int(h)


def win_title(h: int) -> str:
    n = user32.GetWindowTextLengthW(h)
    b = ctypes.create_unicode_buffer(n + 1)
    user32.GetWindowTextW(h, b, n + 1)
    return b.value


def foreground() -> int:
    return int(user32.GetForegroundWindow())


def cursor_pos():
    p = wintypes.POINT()
    user32.GetCursorPos(ctypes.byref(p))
    return (p.x, p.y)


def mouse_buttons_down() -> bool:
    return any(user32.GetAsyncKeyState(v) & 0x8000 for v in (0x01, 0x02, 0x04))


def focus(h: int) -> bool:
    if foreground() == h:
        return True
    if user32.IsIconic(h):
        user32.ShowWindow(h, 9)  # SW_RESTORE
    fg = foreground()
    fgpid = wintypes.DWORD()
    fgtid = user32.GetWindowThreadProcessId(fg, ctypes.byref(fgpid))
    mytid = kernel32.GetCurrentThreadId()
    attached = False
    if fgtid and fgtid != mytid:
        attached = bool(user32.AttachThreadInput(mytid, fgtid, True))
    try:
        user32.BringWindowToTop(h)
        user32.SetForegroundWindow(h)
    finally:
        if attached:
            user32.AttachThreadInput(mytid, fgtid, False)
    for _ in range(40):
        if foreground() == h:
            return True
        time.sleep(0.01)
    return foreground() == h


def _send_input(inp) -> bool:
    return user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)) == 1


def key_event(vk: int, up: bool = False) -> bool:
    inp = INPUT()
    inp.type = INPUT_KEYBOARD
    inp.u.ki.wVk = vk
    inp.u.ki.wScan = user32.MapVirtualKeyW(vk, 0)
    inp.u.ki.dwFlags = KEYEVENTF_KEYUP if up else 0
    return _send_input(inp)


def mouse_click_once():
    inp = INPUT()
    inp.type = INPUT_MOUSE
    inp.u.mi.dwFlags = MOUSEEVENTF_LEFTDOWN
    _send_input(inp)
    time.sleep(0.025)
    inp = INPUT()
    inp.type = INPUT_MOUSE
    inp.u.mi.dwFlags = MOUSEEVENTF_LEFTUP
    _send_input(inp)


def parse_key(chord_str: str):
    parts = [p.strip().upper() for p in chord_str.split('+') if p.strip()]
    mods = []
    vk = None
    for p in parts:
        if p in ('CTRL', 'CONTROL', 'SHIFT', 'ALT'):
            mods.append(VK[p])
        elif p in VK:
            vk = VK[p]
        elif len(p) == 1:
            vk = ord(p)
        else:
            raise ValueError('unknown key: ' + p)
    if vk is None:
        raise ValueError('no key in chord: ' + chord_str)
    return mods, vk


def send_chord(chord_str: str):
    mods, vk = parse_key(chord_str)
    for m in mods:
        key_event(m, False)
        time.sleep(0.008)
    key_event(vk, False)
    time.sleep(0.02)
    key_event(vk, True)
    time.sleep(0.008)
    for m in reversed(mods):
        key_event(m, True)


def type_unicode(text: str):
    for ch in text:
        code = int.from_bytes(ch.encode('utf-16-le'), 'little')
        inp = INPUT()
        inp.type = INPUT_KEYBOARD
        inp.u.ki.wVk = 0
        inp.u.ki.wScan = code
        inp.u.ki.dwFlags = KEYEVENTF_UNICODE
        _send_input(inp)
        inp = INPUT()
        inp.type = INPUT_KEYBOARD
        inp.u.ki.wVk = 0
        inp.u.ki.wScan = code
        inp.u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
        _send_input(inp)
        time.sleep(0.006)


def require_foreground(h: int):
    if mouse_buttons_down():
        raise RuntimeError('mouse_button_down')
    if not focus(h):
        raise RuntimeError('cannot_focus_window (foreground=%s)' % hex(foreground()))


# ----------------------------------------------------------------------------
# UIA bridge
# ----------------------------------------------------------------------------
def run_uia(op: str, timeout: int = 120, **kw) -> dict:
    args = ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', PS1, '-Op', op]
    for k, v in kw.items():
        if v is None:
            continue
        args += ['-' + k, str(v)]
    p = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    out = p.stdout.decode('utf-8', errors='replace').strip()
    if not out:
        err = p.stderr.decode('utf-8', errors='replace').strip()
        raise RuntimeError('uia_no_output: ' + err[:300])
    a = out.find('{')
    b = out.rfind('}')
    if a < 0 or b < a:
        raise RuntimeError('uia_bad_output')
    return json.loads(out[a:b + 1])


def read_window_text(hwnd: str, aid: str = None, ctype: str = None, index: int = 0,
                     source: str = 'auto'):
    kw = {'Hwnd': hwnd, 'Index': index, 'Source': source}
    if aid:
        kw['Aid'] = aid
    if ctype:
        kw['Type'] = ctype
    res = run_uia('read', timeout=180, **kw)
    if not res.get('ok'):
        raise RuntimeError('uia_read_failed: %s' % res.get('error'))
    text = base64.b64decode(res['b64']).decode('utf-8')
    return text, res


SAFE_NAME_PATTERNS = re.compile(
    r"(?i)(message sent|^sending\b|draft discarded|^undo$|^sent\.?$|compose|^send\b|send \?|more send options|"
    r"bcc|recipients|\bto\b|\bcc\b|subject|save & close|discard draft|outside your organization|"
    r"be cautious|sensitive information|dismiss warning|attachment|attach files|error|failed|invalid|"
    r"cannot|can't|limit|exceeded|blocked|not sent|learn more|program policies|google|details|"
    r"minimize|full screen|pop-out|close|help me write|select contacts|accounts|general|labels|inbox|"
    r"filters|forwarding|add-ons|chat|advanced|offline|themes|settings|starred|snoozed|drafts|"
    r"categories|more|reply-to|edit info|change account|send mail as|new message|no subject|"
    r"options|search|undo|open|save|print|paste|copy|cut)")

LABEL_TYPES = {'Button', 'Hyperlink', 'MenuItem', 'TabItem', 'CheckBox', 'RadioButton', 'MenuBar',
               'Window', 'TitleBar', 'ToolTip'}


def safe_name(ctype: str, name: str) -> str:
    if not name:
        return ''
    if EMAIL_RE.search(name) or len(name) > 120 or '\n' in name or '\r' in name:
        return '<redacted len=%d>' % len(name)
    if ctype in ('Edit', 'Document', 'ListItem'):
        return '<redacted len=%d>' % len(name)
    if ctype in LABEL_TYPES:
        return name
    if SAFE_NAME_PATTERNS.search(name):
        return name
    return '<redacted len=%d>' % len(name)


def sanitize_element(el: dict) -> dict:
    el = dict(el)
    el['name'] = safe_name(el.get('type', ''), el.get('name') or '')
    return el


ROLE_MAP = {
    'Edit': 'textbox', 'Document': 'document', 'ComboBox': 'combobox', 'Button': 'button',
    'Hyperlink': 'link', 'ListItem': 'listitem', 'Text': 'text', 'Group': 'group',
    'Window': 'window', 'TitleBar': 'titlebar', 'TabItem': 'tab', 'DataItem': 'item',
    'CheckBox': 'checkbox', 'RadioButton': 'radio', 'MenuItem': 'menuitem',
    'MenuBar': 'menubar', 'ToolTip': 'tooltip', 'List': 'list', 'Image': 'image',
    'Pane': 'pane', 'Custom': 'custom', 'TreeItem': 'treeitem', 'Table': 'table',
}

# Strict allowlist for non-label elements (Text/Group/DataItem/ComboBox) whose Name
# is a known UI phrase. Anything else is treated as content and redacted.
STRICT_SAFE_TEXT = re.compile(
    r"(?i)^(Message sent|Sending|Sent\.?|Undo|Draft discarded\.?|Compose: New Message|Compose|"
    r"Send \?\(Ctrl-Enter\)\?|Send|More send options|Save & close|Discard draft.*|"
    r"Add Bcc recipients.*|Add Cc recipients.*|Bcc - Select contacts|To - Select contacts|"
    r"Cc - Select contacts|BCC recipients|Bcc|To|Cc|Subject|"
    r"Some recipients are outside your organization.*|"
    r"Be cautious about sharing sensitive information.*|Dismiss warning|"
    r"Reply-to address:|Send mail as:.*|Google Account settings|"
    r"Change account settings:.*|Last account activity:.*)$")


def sanitize_label(ctype: str, raw: str):
    """Return (safe_label, redacted_bool) for layout maps. Never leaks content."""
    if not raw:
        return '', False
    if ctype in ('Window', 'TitleBar'):
        if EMAIL_RE.search(raw) or len(raw) > 120 or '\n' in raw or '\r' in raw:
            return '<content len=%d>' % len(raw), True
        return raw, False
    if raw.startswith('Compose:'):
        return 'Compose', False
    if EMAIL_RE.search(raw) or len(raw) > 120 or '\n' in raw or '\r' in raw:
        return '<content len=%d>' % len(raw), True
    if ctype in ('Edit', 'Document', 'ListItem'):
        return '<content len=%d>' % len(raw), True
    if ctype in ('Button', 'Hyperlink', 'MenuItem', 'TabItem', 'CheckBox', 'RadioButton',
                 'MenuBar', 'ToolTip'):
        return raw, False
    if STRICT_SAFE_TEXT.match(raw):
        return raw, False
    return '<content len=%d>' % len(raw), True


def parse_rect(s):
    if not s:
        return None
    try:
        a = [int(float(v)) for v in str(s).split(',')]
        if len(a) != 4:
            return None
        return a
    except Exception:
        return None


def win_class(h: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(h, buf, 256)
    return buf.value


def _describe_layout(el: dict, idx: int):
    ct = el.get('type', '')
    raw = el.get('name') or ''
    label, redacted = sanitize_label(ct, raw)
    rect = parse_rect(el.get('rect'))
    d = {
        'i': idx,
        'role': ROLE_MAP.get(ct, ct.lower()),
        'label': label,
        'aid': el.get('automationId', ''),
        'rect': rect,
        'enabled': bool(el.get('enabled')),
        'content': bool(redacted or ct in ('Edit', 'Document', 'ComboBox', 'ListItem')),
        'offscreen': bool(el.get('is_offscreen')),
    }
    if rect:
        d['center'] = [rect[0] + rect[2] // 2, rect[1] + rect[3] // 2]
    if el.get('has_value'):
        d['value_length'] = el.get('value_length')
    return d


# ----------------------------------------------------------------------------
# Command handlers
# ----------------------------------------------------------------------------
def _slot_opts(a):
    return {'ttl_minutes': getattr(a, 'ttl', None), 'label': getattr(a, 'label', None)}


def cmd_read_file(a):
    reader = getattr(a, 'reader', 'auto') or 'auto'
    text, enc, nbytes, used_reader = extract_file(a.path, reader, a.encoding)
    slot = save_slot(text, a.slot, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'path': os.path.abspath(a.path), 'encoding': enc,
           'reader': used_reader, 'source_bytes': nbytes}
    out.update(text_meta(text))
    return out


def cmd_read_window(a):
    text, res = read_window_text(a.hwnd, a.aid, a.type, a.index, a.source)
    slot = save_slot(text, a.slot, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'hwnd': a.hwnd, 'source': res.get('source'),
           'type': res.get('type'), 'automationId': res.get('automationId'), 'reader': 'uia'}
    out.update(text_meta(text))
    return out


def _resolve_text(arg: str):
    if arg == '@clip':
        return clip_read_text()
    if arg.startswith('@file:'):
        return read_file_text(arg[6:])[0]
    return load_slot(arg)


def cmd_compare(a):
    ta = _resolve_text(a.a)
    tb = _resolve_text(a.b)
    mode = a.norm
    ca = canon(ta, mode)
    cb = canon(tb, mode)
    out = {'ok': True, 'match': ca == cb, 'norm': mode,
           'a': {'chars': len(ta), 'sha256': sha256_hex(ca)},
           'b': {'chars': len(tb), 'sha256': sha256_hex(cb)}}
    if ca != cb:
        n = min(len(ca), len(cb))
        fd = next((i for i in range(n) if ca[i] != cb[i]), n)
        out['first_diff_index'] = fd
        out['length_delta'] = len(cb) - len(ca)
    return out


def cmd_stats(a):
    text = load_slot(a.slot)
    c = canon(text)
    lines = c.split('\n')
    counts = [len(EMAIL_RE.findall(l)) for l in lines]
    out = {'ok': True, 'slot': a.slot}
    out.update(text_meta(text))
    out.update({
        'email_tokens': sum(counts),
        'lines_with_emails': sum(1 for x in counts if x),
        'max_emails_on_line': max(counts) if counts else 0,
        'min_emails_on_line_nonempty': min((x for x in counts if x), default=0),
        'comma_count': c.count(','), 'semicolon_count': c.count(';'),
        'tab_count': c.count('\t'), 'space_count': c.count(' '),
        'max_line_chars': max((len(l) for l in lines), default=0),
    })
    return out


def cmd_lines(a):
    text = canon(load_slot(a.slot))
    lines = text.split('\n')
    rows = []
    for i, line in enumerate(lines):
        if i < a.start:
            continue
        if a.nonempty and not line.strip():
            continue
        rows.append({'line': i, 'len': len(line), 'emails': len(EMAIL_RE.findall(line))})
        if len(rows) >= a.limit:
            break
    return {'ok': True, 'slot': a.slot, 'total_lines': len(lines), 'showing': rows}


def _slice_text(a):
    text = canon(load_slot(a.slot))
    lines = text.split('\n')
    if a.line is not None:
        if a.line < 0 or a.line >= len(lines):
            raise ValueError('line out of range (0..%d)' % (len(lines) - 1))
        return lines[a.line]
    if a.lines:
        m = re.match(r'^(\d+):(\d+)$', a.lines)
        if not m:
            raise ValueError('--lines expects A:B')
        s, e = int(m.group(1)), int(m.group(2))
        return '\n'.join(lines[s:e])
    if a.chars:
        m = re.match(r'^(\d+):(\d+)$', a.chars)
        if not m:
            raise ValueError('--chars expects A:B')
        s, e = int(m.group(1)), int(m.group(2))
        return text[s:e]
    raise ValueError('one of --line, --lines, --chars is required')


def cmd_slice(a):
    sub = _slice_text(a)
    slot = save_slot(sub, a.slot_out, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'parent': a.slot}
    out.update(text_meta(sub))
    return out


def _transform(text, mode):
    if mode == 'lf':
        return canon(text)
    if mode == 'crlf':
        return canon(text).replace('\n', '\r\n')
    if mode == 'strip':
        return text.strip()
    if mode == 'trimlines':
        return canon(text, 'trimlines')
    return text


def cmd_clip_write(a):
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    text = load_slot(a.slot)
    if a.line is not None:
        lines = canon(text).split('\n')
        text = lines[a.line]
    text = _transform(text, a.transform)
    clip_write_text(text)
    back = clip_read_text()
    ok = canon(back) == canon(text)
    return {'ok': True, 'slot': a.slot, 'written_chars': len(text), 'sha256': sha256_hex(canon(text)),
            'clipboard_chars': len(back), 'verified': ok, 'clipboard_seq': clip_seq()}


def cmd_clip_read(a):
    text = clip_read_text()
    slot = save_slot(text, a.slot, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'clipboard_seq': clip_seq()}
    out.update(text_meta(text))
    return out


def cmd_clip_verify(a):
    text = load_slot(a.slot)
    try:
        clip = clip_read_text()
        out = {'ok': True, 'has_text': True, 'seq': clip_seq(),
               'clipboard_chars': len(clip), 'slot_chars': len(text)}
        out['match'] = canon(clip) == canon(text)
        out['clipboard_sha256'] = sha256_hex(canon(clip))
        out['slot_sha256'] = sha256_hex(canon(text))
        return out
    except RuntimeError as e:
        return {'ok': True, 'has_text': False, 'match': False, 'seq': clip_seq(), 'detail': str(e)}


def _restore_clipboard_text(orig_text):
    """Best-effort restore of the previous clipboard text. Returns bool."""
    if orig_text is None:
        return False
    for _ in range(3):
        try:
            clip_write_text(orig_text)
            return canon(clip_read_text()) == canon(orig_text)
        except Exception:
            time.sleep(0.05)
    return False


def perform_paste(h, text, x=None, y=None, guard=None, verify_aid=None, verify_type=None,
                  verify_index=0, verify_norm='strip', wait=0.6, leave_clipboard=False,
                  approval=None):
    """Blind paste core: guard, optional approval, save clipboard, one Ctrl+V,
    optional readback verification, restore clipboard."""
    gerr = require_guard(guard, h, x, y)
    if gerr:
        return gerr
    aerr = require_approval_obj(approval)
    if aerr:
        return aerr
    orig_text = None
    try:
        orig_text = clip_read_text()
    except Exception:
        orig_text = None
    # 1. own the clipboard for this paste
    clip_write_text(text)
    back = clip_read_text()
    if canon(back) != canon(text):
        _restore_clipboard_text(orig_text)
        return {'ok': False, 'error': 'clipboard_readback_mismatch'}
    # 2. focus and put the caret where requested
    try:
        require_foreground(h)
    except Exception:
        _restore_clipboard_text(orig_text)
        raise
    if x is not None and y is not None:
        user32.SetCursorPos(x, y)
        time.sleep(0.02)
        mouse_click_once()
        time.sleep(0.12)
    if foreground() != h:
        restored = _restore_clipboard_text(orig_text)
        return {'ok': False, 'error': 'foreground_lost_before_paste', 'foreground': hex(foreground()),
                'clipboard_restored': restored}
    # 3. one paste
    send_chord('ctrl+v')
    out = {'ok': True, 'hwnd': hex(h), 'pasted_chars': len(text), 'sha256': sha256_hex(canon(text)),
           'clipboard_seq': clip_seq()}
    if verify_aid or verify_type:
        time.sleep(wait)
        try:
            target, res = read_window_text(hex(h), verify_aid, verify_type, verify_index, 'auto')
            out['readback_chars'] = len(target)
            out['readback_sha256'] = sha256_hex(canon(target))
            out['verify_norm'] = verify_norm
            out['verified'] = canon(target, verify_norm) == canon(text, verify_norm)
        except Exception as e:
            out['verified'] = False
            out['readback_error'] = str(e)[:200]
    if orig_text is not None and not leave_clipboard:
        time.sleep(0.12)
        out['clipboard_restored'] = _restore_clipboard_text(orig_text)
    else:
        out['clipboard_restored'] = False
    return out


def cmd_paste(a):
    h = hwnd_int(a.hwnd)
    text = load_slot(a.slot)
    if a.line is not None:
        text = canon(text).split('\n')[a.line]
    if a.transform != 'raw':
        text = _transform(text, a.transform)
    return perform_paste(h, text, x=a.x, y=a.y, guard=getattr(a, 'guard', None),
                         verify_aid=a.verify_aid, verify_type=a.verify_type,
                         verify_index=a.verify_index, verify_norm=a.verify_norm,
                         wait=a.wait, leave_clipboard=a.leave_clipboard,
                         approval=approval_spec_from_args(a))


def cmd_key(a):
    h = hwnd_int(a.hwnd)
    gerr = require_guard(getattr(a, 'guard', None), h)
    if gerr:
        return gerr
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    require_foreground(h)
    sent = []
    for c in a.chords:
        send_chord(c)
        sent.append(c)
        time.sleep(0.035)
    return {'ok': True, 'hwnd': hex(h), 'sent': sent, 'foreground': hex(foreground())}


def cmd_type(a):
    h = hwnd_int(a.hwnd)
    gerr = require_guard(getattr(a, 'guard', None), h)
    if gerr:
        return gerr
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    text = load_slot(a.slot) if a.slot else a.literal
    if text is None:
        raise ValueError('--slot or --literal required')
    require_foreground(h)
    type_unicode(text)
    return {'ok': True, 'hwnd': hex(h), 'chars': len(text)}


def cmd_click(a):
    h = hwnd_int(a.hwnd)
    gerr = require_guard(getattr(a, 'guard', None), h, a.x, a.y)
    if gerr:
        return gerr
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    require_foreground(h)
    user32.SetCursorPos(a.x, a.y)
    time.sleep(0.025)
    if foreground() != h:
        return {'ok': False, 'error': 'foreground_lost'}
    mouse_click_once()
    return {'ok': True, 'hwnd': hex(h), 'at': [a.x, a.y]}


def cmd_triple(a):
    h = hwnd_int(a.hwnd)
    gerr = require_guard(getattr(a, 'guard', None), h, a.x, a.y)
    if gerr:
        return gerr
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    require_foreground(h)
    user32.SetCursorPos(a.x, a.y)
    time.sleep(0.03)
    for i in range(3):
        if foreground() != h:
            return {'ok': False, 'error': 'foreground_lost_before_click', 'click': i}
        if cursor_pos() != (a.x, a.y):
            return {'ok': False, 'error': 'cursor_moved', 'cursor': list(cursor_pos())}
        mouse_click_once()
        if i < 2:
            time.sleep(a.gap / 1000.0)
    return {'ok': True, 'hwnd': hex(h), 'clicks': 3, 'at': [a.x, a.y]}


def cmd_focus(a):
    h = hwnd_int(a.hwnd)
    ok = focus(h)
    return {'ok': ok, 'hwnd': hex(h), 'foreground': hex(foreground()), 'title': win_title(h),
            'is_foreground': foreground() == h}


def cmd_windows(a):
    rows = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(h, lp):
        try:
            if not user32.IsWindowVisible(h):
                return True
            t = win_title(h)
            if not t:
                return True
            if a.title and not re.search(a.title, t, re.I):
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
            buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(h, buf, 256)
            rows.append({'hwnd': '0x%X' % int(h), 'pid': int(pid.value), 'class': buf.value, 'title': t})
        except Exception:
            pass
        return True

    user32.EnumWindows(PROC(cb), 0)
    return {'ok': True, 'count': len(rows), 'windows': rows}


def cmd_elements(a):
    kw = {'Hwnd': a.hwnd, 'Max': a.max}
    if a.aid:
        kw['Aid'] = a.aid
    if a.type:
        kw['Type'] = a.type
    if a.name_regex:
        kw['NameRegex'] = a.name_regex
    res = run_uia('elements', timeout=60, **kw)
    if not res.get('ok'):
        return res
    res['elements'] = [sanitize_element(e) for e in res.get('elements', [])]
    return res


def cmd_focused(a):
    res = run_uia('focused', timeout=30)
    if res.get('ok'):
        res = sanitize_element(res)
    return res


def cmd_selection(a):
    return run_uia('selection', timeout=60, Hwnd=a.hwnd)


def shape_view(text: str) -> str:
    out = []
    for ch in text:
        if 'a' <= ch <= 'z':
            out.append('x')
        elif 'A' <= ch <= 'Z':
            out.append('X')
        elif '0' <= ch <= '9':
            out.append('0')
        else:
            out.append(ch)
    return ''.join(out)


def stars_view(text: str) -> str:
    return ''.join('*' if ch not in '\r\n' else ch for ch in text)


def summary_view(text: str, max_rows: int = 200, start_line: int = 0):
    lines = canon(text).split('\n')
    rows = []
    for i, l in enumerate(lines):
        if i < start_line:
            continue
        rows.append('line %d: len=%d emails=%d nonempty=%s' % (i, len(l), len(EMAIL_RE.findall(l)), bool(l.strip())))
        if len(rows) >= max_rows:
            break
    return rows


def cmd_mask(a):
    text = load_slot(a.slot)
    mode = getattr(a, 'mode', None) or 'gibberish'
    lines = canon(text).split('\n')
    if mode == 'summary':
        rows = summary_view(text, max_rows=(a.chars or 200), start_line=a.start)
        return {'ok': True, 'slot': a.slot, 'mode': 'summary', 'total_lines': len(lines),
                'summary': rows}
    if a.line is not None:
        text = lines[a.line]
    start = a.start
    end = min(len(text), start + a.chars)
    seg = text[start:end]
    if mode == 'shape':
        view = shape_view(seg)
    elif mode == 'stars':
        view = stars_view(seg)
    else:
        view = masked_view(seg, a.seed)
    return {'ok': True, 'slot': a.slot, 'mode': mode, 'line': a.line, 'start': start, 'end': end,
            'total_chars': len(text), 'masked': view}


def masked_view(text: str, seed: str = '') -> str:
    base = hashlib.sha256((seed + ':' + sha256_hex(text)).encode('utf-8')).digest()
    out = []
    block = base
    idx = 0
    for i, ch in enumerate(text):
        if idx >= len(block):
            block = hashlib.sha256(block + i.to_bytes(8, 'little')).digest()
            idx = 0
        b = block[idx]
        idx += 1
        if 'a' <= ch <= 'z':
            out.append(chr(97 + (b % 26)))
        elif 'A' <= ch <= 'Z':
            out.append(chr(65 + (b % 26)))
        elif '0' <= ch <= '9':
            out.append(chr(48 + (b % 10)))
        else:
            out.append(ch)
    return ''.join(out)


def _slot_meta_public(slot: str) -> dict:
    m = slot_meta(slot)
    out = {}
    if m.get('label'):
        out['label'] = m['label']
    if m.get('created'):
        out['created_age_s'] = round(max(0.0, time.time() - m['created']), 1)
    if m.get('ttl_minutes'):
        out['ttl_minutes'] = m['ttl_minutes']
    if m.get('expires'):
        out['expires_in_s'] = round(m['expires'] - time.time(), 1)
    return out


def cmd_slots(a):
    os.makedirs(VAULT_DIR, exist_ok=True)
    rows = []
    for fn in sorted(os.listdir(VAULT_DIR)):
        if fn.endswith('.bin'):
            slot = fn[:-4]
            row = {'slot': slot}
            row.update(_slot_meta_public(slot))
            try:
                text = load_slot(slot)
                row.update({'chars': len(text), 'lines': len(canon(text).split('\n')),
                            'sha256': sha256_hex(canon(text))})
            except Exception as e:
                row['error'] = str(e)[:80]
            rows.append(row)
    return {'ok': True, 'count': len(rows), 'slots': rows}


def cmd_slot_info(a):
    text = load_slot(a.slot)
    out = {'ok': True, 'slot': a.slot}
    out.update(_slot_meta_public(a.slot))
    out.update(text_meta(text))
    return out


def cmd_prune(a):
    pruned = []
    if os.path.isdir(VAULT_DIR):
        for fn in sorted(os.listdir(VAULT_DIR)):
            if fn.endswith('.bin'):
                slot = fn[:-4]
                try:
                    load_slot(slot)
                except Exception as e:
                    if 'expired' in str(e):
                        pruned.append(slot)
    # remove orphan meta files
    if os.path.isdir(VAULT_DIR):
        for fn in os.listdir(VAULT_DIR):
            if fn.endswith('.meta.json') and not os.path.exists(os.path.join(VAULT_DIR, fn[:-10] + '.bin')):
                try:
                    os.remove(os.path.join(VAULT_DIR, fn))
                except Exception:
                    pass
    return {'ok': True, 'pruned': len(pruned), 'slots': pruned}


def cmd_map(a):
    """Content-blind layout map of a whole window/app: controls, labels (UI only),
    rectangles, centers. Values and content-like names are never printed."""
    h = hwnd_int(a.hwnd)
    r = wintypes.RECT()
    user32.GetWindowRect(h, ctypes.byref(r))
    wrect = [r.left, r.top, r.right - r.left, r.bottom - r.top]
    res = run_uia('elements', timeout=120, Hwnd=a.hwnd, Max=a.max_raw)
    if not res.get('ok'):
        return res
    rows = res.get('elements', [])
    wanted = [t.strip() for t in a.type.split(',')] if a.type else None
    out = []
    for el in rows:
        ct = el.get('type', '')
        if wanted and ct not in wanted:
            continue
        rect = parse_rect(el.get('rect'))
        if not a.all:
            if el.get('is_offscreen') or not rect or rect[2] <= 0 or rect[3] <= 0:
                continue
            if (rect[0] + rect[2] <= wrect[0] or rect[0] >= wrect[0] + wrect[2] or
                    rect[1] + rect[3] <= wrect[1] or rect[1] >= wrect[1] + wrect[3]):
                continue
        out.append(_describe_layout(el, len(out)))
    if a.sort == 'pos':
        out.sort(key=lambda d: ((d.get('rect') or [0, 0])[1], (d.get('rect') or [0, 0])[0]))
    shown = out[:a.show]
    for i, d in enumerate(shown):
        d['i'] = i
    return {'ok': True,
            'window': {'hwnd': hex(h), 'title': win_title(h), 'class': win_class(h), 'rect': wrect},
            'total_raw': len(rows), 'matched': len(out), 'shown': len(shown), 'elements': shown}


def cmd_locate(a):
    """Find UI controls by safe label / role / automation id. Labels are matched only
    against the sanitized UI label, never against hidden content."""
    h = hwnd_int(a.hwnd)
    if not (a.label or a.role or a.aid):
        raise ValueError('one of --label, --role, --aid is required')
    res = run_uia('elements', timeout=120, Hwnd=a.hwnd, Max=a.max_raw)
    if not res.get('ok'):
        return res
    wanted = [t.strip() for t in a.type.split(',')] if a.type else None
    role_wanted = a.role.lower() if a.role else None
    matches = []
    for el in res.get('elements', []):
        ct = el.get('type', '')
        if wanted and ct not in wanted:
            continue
        if a.aid and not re.search(a.aid, el.get('automationId') or '', re.I):
            continue
        d = _describe_layout(el, 0)
        if role_wanted and d['role'] != role_wanted:
            continue
        if a.label:
            if d['content']:
                continue
            if not re.search(a.label, d['label'], re.I):
                continue
        matches.append(d)
    matches.sort(key=lambda d: (d['offscreen'], (d.get('rect') or [0, 0])[1], (d.get('rect') or [0, 0])[0]))
    matches = matches[:a.limit]
    for i, d in enumerate(matches):
        d['i'] = i
    return {'ok': True, 'hwnd': hex(h), 'title': win_title(h), 'count': len(matches), 'matches': matches}


# ----------------------------------------------------------------------------
# Window guard
# ----------------------------------------------------------------------------
GUARD_RE = re.compile(r'^[A-Za-z0-9_.\-]{1,48}$')


def _guard_path(name: str) -> str:
    if not GUARD_RE.match(name or ''):
        raise ValueError('invalid guard name')
    return os.path.join(GUARDS_DIR, name + '.json')


def window_snapshot(h: int) -> dict:
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
    r = wintypes.RECT()
    user32.GetWindowRect(h, ctypes.byref(r))
    return {'hwnd': hex(h), 'pid': int(pid.value), 'class': win_class(h), 'title': win_title(h),
            'rect': [r.left, r.top, r.right - r.left, r.bottom - r.top]}


def _pid_of_hwnd(h: int) -> int:
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
    return int(pid.value)


def element_at_point(x: int, y: int, target_h: int = None):
    """Element at screen x,y. If target_h is given, the point must belong to that
    window's process (not a covering window). Returns (element, error)."""
    res = run_uia('atpoint', timeout=30, X=int(x), Y=int(y))
    if not res.get('ok'):
        return None, 'no_element_at_point'
    d = _describe_layout(res, 0)
    if target_h is not None:
        nh = res.get('native_hwnd') or ''
        try:
            nh_i = hwnd_int(nh)
        except Exception:
            nh_i = 0
        if not nh_i:
            return None, 'point_not_on_target_window'
        if _pid_of_hwnd(nh_i) != _pid_of_hwnd(target_h):
            return None, 'point_not_on_target_window'
    return d, None


def point_signature(x: int, y: int, target_h: int):
    d, err = element_at_point(x, y, target_h)
    if not d:
        return None, err
    return {'x': int(x), 'y': int(y), 'role': d['role'], 'label': d['label'], 'aid': d['aid']}, None


def load_guard(name: str) -> dict:
    with open(_guard_path(name), 'r', encoding='utf-8') as f:
        return json.load(f)


def save_guard(name: str, g: dict):
    os.makedirs(GUARDS_DIR, exist_ok=True)
    with open(_guard_path(name), 'w', encoding='utf-8') as f:
        json.dump(g, f, ensure_ascii=False, indent=1)


def _parse_point(s: str):
    m = re.match(r'^\s*(-?\d+)\s*,\s*(-?\d+)\s*$', s or '')
    if not m:
        raise ValueError('--at expects X,Y')
    return int(m.group(1)), int(m.group(2))


def guard_problems(g: dict, x=None, y=None):
    """Return a list of changed things vs the guard snapshot (empty = all good)."""
    problems = []
    h = hwnd_int(g['hwnd'])
    if not user32.IsWindow(h):
        return ['window_gone']
    snap = window_snapshot(h)
    for k in ('pid', 'class', 'title', 'rect'):
        if snap.get(k) != g.get(k):
            problems.append(k + '_changed')
    gp = g.get('point')
    if gp:
        d, derr = element_at_point(gp['x'], gp['y'], h)
        if not d:
            problems.append(derr or 'no_element_at_guard_point')
        elif (d['role'], d['label'], d['aid']) != (gp['role'], gp['label'], gp['aid']):
            problems.append('guard_element_changed')
        if x is not None and y is not None and (int(x), int(y)) != (gp['x'], gp['y']):
            d2, derr2 = element_at_point(x, y, h)
            if not d2:
                problems.append(derr2 or 'no_element_at_target_point')
            elif (d2['role'], d2['label'], d2['aid']) != (gp['role'], gp['label'], gp['aid']) or not d2.get('rect'):
                problems.append('target_point_not_guarded_element')
            else:
                rr = d2['rect']
                if not (rr[0] <= x < rr[0] + rr[2] and rr[1] <= y < rr[1] + rr[3]):
                    problems.append('target_point_outside_guarded_element')
    return problems


def require_guard(name, h: int, x=None, y=None):
    """None if guard passes (or no guard requested), else an error result dict."""
    if not name:
        return None
    try:
        g = load_guard(name)
    except Exception:
        return {'ok': False, 'error': 'guard_missing', 'guard': name}
    if hwnd_int(g['hwnd']) != h:
        return {'ok': False, 'error': 'guard_failed', 'guard': name, 'detail': ['hwnd_changed']}
    probs = guard_problems(g, x, y)
    if probs:
        return {'ok': False, 'error': 'guard_failed', 'guard': name, 'detail': probs,
                'window_now': window_snapshot(h)}
    return None


def cmd_guard_set(a):
    h = hwnd_int(a.hwnd)
    if not user32.IsWindow(h):
        return {'ok': False, 'error': 'window_not_found'}
    snap = window_snapshot(h)
    if a.expect_title and not re.search(a.expect_title, snap['title'], re.I):
        return {'ok': False, 'error': 'title_not_expected', 'title': snap['title']}
    g = {'name': a.name, 'created': time.strftime('%Y-%m-%d %H:%M:%S'), **snap}
    if a.at:
        x, y = _parse_point(a.at)
        sig, err = point_signature(x, y, h)
        if not sig:
            return {'ok': False, 'error': err or 'no_element_at_point', 'at': [x, y]}
        g['point'] = sig
    save_guard(a.name, g)
    return {'ok': True, 'guard': a.name, 'window': snap, 'point': g.get('point')}


def cmd_guard_check(a):
    try:
        g = load_guard(a.name)
    except Exception:
        return {'ok': False, 'error': 'guard_missing', 'guard': a.name}
    x = y = None
    if a.at:
        x, y = _parse_point(a.at)
    probs = guard_problems(g, x, y)
    return {'ok': len(probs) == 0, 'match': len(probs) == 0, 'guard': a.name,
            'problems': probs, 'expected': g, 'window_now': window_snapshot(hwnd_int(g['hwnd']))}


def cmd_guard_list(a):
    os.makedirs(GUARDS_DIR, exist_ok=True)
    rows = []
    for fn in sorted(os.listdir(GUARDS_DIR)):
        if fn.endswith('.json'):
            try:
                g = load_guard(fn[:-5])
                rows.append({'guard': fn[:-5], 'hwnd': g['hwnd'], 'title': g['title'], 'rect': g['rect'],
                             'has_point': bool(g.get('point'))})
            except Exception as e:
                rows.append({'guard': fn[:-5], 'error': str(e)[:80]})
    return {'ok': True, 'count': len(rows), 'guards': rows}


def cmd_guard_clear(a):
    name = a.name
    if name == '*':
        if os.path.isdir(GUARDS_DIR):
            for fn in os.listdir(GUARDS_DIR):
                if fn.endswith('.json'):
                    os.remove(os.path.join(GUARDS_DIR, fn))
        return {'ok': True, 'cleared': '*'}
    p = _guard_path(name)
    if os.path.exists(p):
        os.remove(p)
        return {'ok': True, 'cleared': name}
    return {'ok': False, 'error': 'guard_missing', 'guard': name}


# ----------------------------------------------------------------------------
# Pluggable readers: text, Office (docx/xlsx/pptx), PDF, OCR images, Explorer
# ----------------------------------------------------------------------------
def _docx_text(path: str) -> str:
    W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read('word/document.xml'))
    paras = []
    for p in root.iter(W + 'p'):
        buf = []
        for node in p.iter():
            if node.tag == W + 't':
                buf.append(node.text or '')
            elif node.tag == W + 'tab':
                buf.append('\t')
            elif node.tag == W + 'br':
                buf.append('\n')
        paras.append(''.join(buf))
    return '\n'.join(paras)


def _xlsx_text(path: str) -> str:
    NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        shared = []
        if 'xl/sharedStrings.xml' in names:
            sroot = ET.fromstring(z.read('xl/sharedStrings.xml'))
            for si in sroot.findall(NS + 'si'):
                shared.append(''.join(t.text or '' for t in si.iter(NS + 't')))
        sheets = sorted(n for n in names if re.match(r'^xl/worksheets/sheet\d+\.xml$', n))
        rows_out = []
        for sh in sheets:
            root = ET.fromstring(z.read(sh))
            for row in root.iter(NS + 'row'):
                vals = []
                for c in row.findall(NS + 'c'):
                    t = c.get('t')
                    v = c.find(NS + 'v')
                    if t == 'inlineStr':
                        isel = c.find(NS + 'is')
                        val = ''.join(x.text or '' for x in isel.iter(NS + 't')) if isel is not None else ''
                    elif v is None:
                        val = ''
                    elif t == 's':
                        try:
                            val = shared[int(v.text)]
                        except Exception:
                            val = ''
                    else:
                        val = v.text or ''
                    vals.append(val)
                rows_out.append('\t'.join(vals))
    return '\n'.join(rows_out)


def _pptx_text(path: str) -> str:
    A = '{http://schemas.openxmlformats.org/drawingml/2006/main}'
    with zipfile.ZipFile(path) as z:
        slides = sorted((n for n in z.namelist() if re.match(r'^ppt/slides/slide\d+\.xml$', n)),
                        key=lambda n: int(re.search(r'(\d+)\.xml$', n).group(1)))
        out = []
        for idx, sn in enumerate(slides, 1):
            root = ET.fromstring(z.read(sn))
            lines = []
            for p in root.iter(A + 'p'):
                buf = []
                for node in p.iter():
                    if node.tag == A + 't':
                        buf.append(node.text or '')
                    elif node.tag == A + 'br':
                        buf.append('\n')
                s = ''.join(buf)
                if s:
                    lines.append(s)
            if lines:
                out.append('--- slide %d ---' % idx)
                out.extend(lines)
    return '\n'.join(out)


def _pdf_text(path: str) -> str:
    try:
        from pypdf import PdfReader
    except Exception:
        try:
            from PyPDF2 import PdfReader
        except Exception:
            try:
                import fitz
                doc = fitz.open(path)
                return '\n'.join(page.get_text() for page in doc)
            except Exception:
                raise RuntimeError('reader_unavailable: pdf (install pypdf: python -m pip install pypdf)')
    reader = PdfReader(path)
    return '\n'.join((pg.extract_text() or '') for pg in reader.pages)


def _ocr_text(path: str) -> str:
    try:
        from PIL import Image
        import pytesseract
    except Exception:
        raise RuntimeError('ocr_unavailable: install pillow and pytesseract')
    cands = []
    if os.environ.get('TESSERACT_CMD'):
        cands.append(os.environ['TESSERACT_CMD'])
    cands += [r'C:\Program Files\Tesseract-OCR\tesseract.exe',
              r'C:\Program Files (x86)\Tesseract-OCR\tesseract.exe']
    w = shutil.which('tesseract')
    if w:
        cands.append(w)
    exe = next((c for c in cands if c and os.path.exists(c)), None)
    if not exe:
        raise RuntimeError('ocr_unavailable: tesseract binary not found (install Tesseract-OCR or set TESSERACT_CMD)')
    pytesseract.pytesseract.tesseract_cmd = exe
    with Image.open(path) as im:
        return pytesseract.image_to_string(im)


def extract_file(path: str, reader: str = 'auto', encoding: str = 'auto'):
    """Return (text, encoding, source_bytes, reader_used). Text stays in-process."""
    ext = os.path.splitext(path)[1].lower()
    if reader in (None, '', 'auto'):
        if ext in ('.docx', '.xlsx', '.pptx', '.pdf'):
            reader = ext[1:]
        elif ext in ('.png', '.jpg', '.jpeg', '.bmp', '.tif', '.tiff', '.webp', '.gif'):
            reader = 'ocr'
        else:
            reader = 'text'
    if reader == 'text':
        text, enc, nbytes = read_file_text(path, encoding)
        return text, enc, nbytes, 'text'
    nbytes = os.path.getsize(path)
    if reader == 'docx':
        return _docx_text(path), 'docx-xml', nbytes, 'docx'
    if reader == 'xlsx':
        return _xlsx_text(path), 'xlsx-xml', nbytes, 'xlsx'
    if reader == 'pptx':
        return _pptx_text(path), 'pptx-xml', nbytes, 'pptx'
    if reader == 'pdf':
        return _pdf_text(path), 'pdf', nbytes, 'pdf'
    if reader == 'ocr':
        return _ocr_text(path), 'ocr', nbytes, 'ocr'
    raise ValueError('unknown reader: %s' % reader)


def cmd_read_explorer(a):
    res = run_uia('listtext', timeout=120, Hwnd=a.hwnd, Max=a.max)
    if not res.get('ok'):
        return res
    text = base64.b64decode(res.get('b64', '')).decode('utf-8')
    slot = save_slot(text, a.slot, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'hwnd': a.hwnd, 'reader': 'explorer', 'items': res.get('count')}
    out.update(text_meta(text))
    return out


# ----------------------------------------------------------------------------
# Clipboard save / restore / clear
# ----------------------------------------------------------------------------
def cmd_clip_save(a):
    text = clip_read_text()
    slot = save_slot(text, a.slot or ('clip_' + time.strftime('%Y%m%d_%H%M%S')), **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'saved_slot': slot, 'clipboard_seq': clip_seq()}
    out.update(text_meta(text))
    return out


def cmd_clip_restore(a):
    text = load_slot(a.slot)
    clip_write_text(text)
    back = clip_read_text()
    ok = canon(back) == canon(text)
    return {'ok': True, 'slot': a.slot, 'restored_chars': len(back), 'verified': ok,
            'sha256': sha256_hex(canon(text)), 'clipboard_seq': clip_seq()}


def cmd_clip_clear(a):
    ok = clip_clear()
    return {'ok': True, 'clipboard_cleared': ok, 'clipboard_seq': clip_seq()}


# ----------------------------------------------------------------------------
# Panic (wipe vault + clipboard + scratch windows)
# ----------------------------------------------------------------------------
SCRATCH_TITLE_RE = re.compile(r'^(BLIND[_ ]|APPROVAL REQUIRED)', re.I)
try:
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
except Exception:
    pass


def _clear_dir_files(path, suffix=None):
    n = 0
    if os.path.isdir(path):
        for fn in os.listdir(path):
            p = os.path.join(path, fn)
            try:
                if os.path.isfile(p):
                    os.remove(p)
                    if suffix is None or fn.endswith(suffix):
                        n += 1
            except Exception:
                pass
    return n


def cmd_panic(a):
    slots_cleared = 0
    if os.path.isdir(VAULT_DIR):
        slots_cleared = sum(1 for fn in os.listdir(VAULT_DIR) if fn.endswith('.bin'))
    _clear_dir_files(VAULT_DIR)
    snapshots_cleared = 0
    if os.path.isdir(SNAPSHOTS_DIR):
        snapshots_cleared = sum(1 for fn in os.listdir(SNAPSHOTS_DIR) if fn.endswith('.bin'))
    _clear_dir_files(SNAPSHOTS_DIR)
    guards_cleared = 0
    if os.path.isdir(GUARDS_DIR):
        guards_cleared = sum(1 for fn in os.listdir(GUARDS_DIR) if fn.endswith('.json'))
    _clear_dir_files(GUARDS_DIR)
    _clear_dir_files(APPROVALS_DIR)
    clip_ok = clip_clear()
    pat = re.compile(getattr(a, 'close_titles', None) or SCRATCH_TITLE_RE.pattern, re.I)
    closed = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(h, lp):
        try:
            if not user32.IsWindowVisible(h):
                return True
            t = win_title(h)
            if t and pat.search(t):
                user32.PostMessageW(h, 0x0010, 0, 0)  # WM_CLOSE
                closed.append({'hwnd': '0x%X' % int(h), 'title': t})
        except Exception:
            pass
        return True

    user32.EnumWindows(PROC(cb), 0)
    return {'ok': True, 'slots_cleared': slots_cleared, 'snapshots_cleared': snapshots_cleared,
            'guards_cleared': guards_cleared, 'clipboard_cleared': clip_ok,
            'windows_closed': len(closed), 'closed': closed}


# ----------------------------------------------------------------------------
# Duplicate finder & address sanity report
# ----------------------------------------------------------------------------
def cmd_duplicates(a):
    text = canon(load_slot(a.slot))
    lines = text.split('\n')
    emails = [m.group(0).lower() for m in EMAIL_RE.finditer(text)]
    ce = Counter(emails)
    dup_emails = {k: v for k, v in ce.items() if v > 1}
    line_idx = {}
    for i, l in enumerate(lines):
        s = l.strip()
        if s:
            line_idx.setdefault(s, []).append(i)
    groups = [{'lines': v[:40], 'count': len(v)} for v in line_idx.values() if len(v) > 1]
    groups.sort(key=lambda g: (-g['count'], g['lines'][0]))
    nonempty = sum(1 for l in lines if l.strip())
    return {
        'ok': True, 'slot': a.slot,
        'emails': {
            'total': len(emails), 'unique': len(ce),
            'duplicate_occurrences': sum(v - 1 for v in dup_emails.values()),
            'duplicated_addresses': len(dup_emails),
            'max_copies': max(ce.values()) if ce else 0,
            'top_group_sizes': sorted((v for v in ce.values() if v > 1), reverse=True)[:10],
        },
        'lines': {
            'total': len(lines), 'nonempty': nonempty, 'unique_nonempty': len(line_idx),
            'duplicate_occurrences': nonempty - len(line_idx),
            'duplicated_groups': len(groups),
            'max_copies': max((len(v) for v in line_idx.values()), default=0),
            'groups': groups[:a.limit],
        },
    }


STRICT_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def cmd_check_emails(a):
    text = canon(load_slot(a.slot))
    lines = text.split('\n')
    tokens = [t for t in re.split(r'[\s,;<>()\[\]\"\'|]+', text) if t]
    email_like = [t for t in tokens if '@' in t]
    valid = []
    malformed = []
    for t in email_like:
        if STRICT_EMAIL_RE.match(t):
            valid.append(t.lower())
        else:
            malformed.append(t)
    cv = Counter(valid)
    dup = sum(v - 1 for v in cv.values() if v > 1)
    line_counts = [len(EMAIL_RE.findall(l)) for l in lines]
    lengths = Counter(len(t) for t in malformed)
    return {
        'ok': True, 'slot': a.slot,
        'total_tokens': len(tokens), 'email_like_tokens': len(email_like),
        'valid_looking': len(valid), 'unique_valid': len(cv),
        'duplicate_occurrences': dup,
        'duplicated_addresses': sum(1 for v in cv.values() if v > 1),
        'malformed': len(malformed),
        'malformed_length_histogram': dict(sorted(lengths.items())[:20]),
        'lines_total': len(lines),
        'lines_with_emails': sum(1 for x in line_counts if x),
        'lines_without_emails': sum(1 for x, l in zip(line_counts, lines) if x == 0),
        'nonempty_lines_without_emails': sum(1 for x, l in zip(line_counts, lines) if x == 0 and l.strip()),
        'max_emails_on_line': max(line_counts) if line_counts else 0,
    }


# ----------------------------------------------------------------------------
# Snapshots & undo (encrypted copies; restore to slot / file / window)
# ----------------------------------------------------------------------------
SNAP_RE = re.compile(r'^[A-Za-z0-9_.\-]{1,64}$')


def _snap_paths(name):
    if not SNAP_RE.match(name or ''):
        raise ValueError('invalid snapshot name (letters, digits, _ . - only)')
    return (os.path.join(SNAPSHOTS_DIR, name + '.bin'),
            os.path.join(SNAPSHOTS_DIR, name + '.json'))


def _write_snapshot(name, text, source=None, label=None):
    os.makedirs(SNAPSHOTS_DIR, exist_ok=True)
    bpath, mpath = _snap_paths(name)
    blob = dpapi_protect(text.encode('utf-8'))
    with open(bpath + '.tmp', 'wb') as f:
        f.write(blob)
    os.replace(bpath + '.tmp', bpath)
    meta = {'name': name, 'source': source, 'created': time.time(),
            'label': clean_label(label) or clean_label(source)}
    meta.update(text_meta(text))
    with open(mpath, 'w', encoding='utf-8') as f:
        json.dump(meta, f)
    return meta


def _read_snapshot(name):
    bpath, mpath = _snap_paths(name)
    if not os.path.exists(bpath):
        raise FileNotFoundError('snapshot not found: ' + name)
    with open(bpath, 'rb') as f:
        text = dpapi_unprotect(f.read()).decode('utf-8')
    meta = {}
    if os.path.exists(mpath):
        with open(mpath, 'r', encoding='utf-8') as f:
            meta = json.load(f)
    if meta.get('sha256') and sha256_hex(canon(text)) != meta['sha256']:
        raise RuntimeError('snapshot_corrupt')
    return text, meta


def cmd_snapshot(a):
    text = load_slot(a.slot)
    name = a.name or ('snap_' + a.slot + '_' + time.strftime('%Y%m%d_%H%M%S'))
    meta = _write_snapshot(name, text, source=a.slot, label=a.label)
    return {'ok': True, 'snapshot': name, 'slot': a.slot, 'chars': meta['chars'],
            'lines': meta['lines'], 'sha256': meta['sha256']}


def cmd_snapshots(a):
    rows = []
    if os.path.isdir(SNAPSHOTS_DIR):
        for fn in sorted(os.listdir(SNAPSHOTS_DIR)):
            if fn.endswith('.json'):
                try:
                    with open(os.path.join(SNAPSHOTS_DIR, fn), 'r', encoding='utf-8') as f:
                        m = json.load(f)
                    rows.append({'snapshot': m.get('name', fn[:-5]), 'source': m.get('source'),
                                 'label': m.get('label'), 'created_age_s': round(max(0.0, time.time() - m.get('created', 0)), 1),
                                 'chars': m.get('chars'), 'lines': m.get('lines'), 'sha256': m.get('sha256')})
                except Exception as e:
                    rows.append({'snapshot': fn[:-5], 'error': str(e)[:80]})
    return {'ok': True, 'count': len(rows), 'snapshots': rows}


def cmd_restore(a):
    text, meta = _read_snapshot(a.name)
    aerr = require_approval_obj(approval_spec_from_args(a))
    if aerr:
        return aerr
    dests = [a.to_file is not None, a.to_window is not None, a.to_slot is not None]
    if sum(dests) != 1:
        raise ValueError('exactly one of --to-file, --to-window, --to-slot is required')
    base = {'ok': True, 'snapshot': a.name, 'chars': len(text), 'lines': canon(text).count('\n') + 1,
            'sha256': sha256_hex(canon(text))}
    if a.to_slot is not None:
        slot = save_slot(text, a.to_slot, **_slot_opts(a))
        base.update({'restored_to': 'slot', 'slot': slot, 'verified': True})
        return base
    if a.to_file is not None:
        pre = None
        if os.path.exists(a.to_file):
            try:
                old, _, _ = read_file_text(a.to_file, 'auto')
                pre = 'autofile_' + time.strftime('%Y%m%d_%H%M%S') + '_' + secrets.token_hex(2)
                _write_snapshot(pre, old, source=a.to_file, label='auto snapshot before restore')
            except Exception:
                pre = None
        data = text.encode('utf-8')
        parent = os.path.dirname(os.path.abspath(a.to_file))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        tmp = a.to_file + '.blindtmp'
        with open(tmp, 'wb') as f:
            f.write(data)
        os.replace(tmp, a.to_file)
        back, _, _ = read_file_text(a.to_file, 'utf-8')
        base.update({'restored_to': 'file', 'path': os.path.abspath(a.to_file), 'bytes': len(data),
                     'verified': canon(back) == canon(text), 'pre_snapshot': pre})
        return base
    h = hwnd_int(a.to_window)
    r = perform_paste(h, text, x=a.x, y=a.y, guard=a.guard, verify_aid=a.verify_aid,
                      verify_type=a.verify_type, verify_index=a.verify_index,
                      verify_norm=a.verify_norm, wait=a.wait, leave_clipboard=a.leave_clipboard,
                      approval=None)
    r['snapshot'] = a.name
    if r.get('ok'):
        r['restored_to'] = 'window'
    return r


# ----------------------------------------------------------------------------
# Watch mode (hash-change only, metadata events)
# ----------------------------------------------------------------------------
def _watch_loop(get_text, target, interval, duration, max_events):
    start = time.time()
    prev_text = get_text()
    prev = text_meta(prev_text)
    print(json.dumps({'ok': True, 'event': 'baseline', 'target': target, 'changed': False,
                      'sha256': prev['sha256'], 'chars': prev['chars'], 'lines': prev['lines']}), flush=True)
    events = 0
    while True:
        elapsed = time.time() - start
        if duration and elapsed >= duration:
            break
        wait = min(interval, max(0.02, duration - elapsed)) if duration else interval
        time.sleep(max(0.02, wait))
        try:
            text = get_text()
        except Exception as e:
            print(json.dumps({'ok': False, 'event': 'watch_error', 'target': target, 'error': str(e)[:200]}), flush=True)
            break
        m = text_meta(text)
        if m['sha256'] != prev['sha256'] or m['chars'] != prev['chars']:
            events += 1
            print(json.dumps({'ok': True, 'event': 'change', 'target': target, 'changed': True,
                              'elapsed_s': round(time.time() - start, 3),
                              'prev_sha256': prev['sha256'], 'sha256': m['sha256'],
                              'chars': m['chars'], 'lines': m['lines'],
                              'delta_chars': m['chars'] - prev['chars']}), flush=True)
            prev = m
            if max_events and events >= max_events:
                break
    return {'ok': True, 'event': 'watch_end', 'target': target, 'events': events,
            'elapsed_s': round(time.time() - start, 3), 'final_sha256': prev['sha256'],
            'chars': prev['chars']}


def cmd_watch_file(a):
    path = os.path.abspath(a.path)
    return _watch_loop(lambda: read_file_text(path)[0], path, a.interval, a.for_s, a.max_events)


def cmd_watch_window(a):
    def get():
        return read_window_text(a.hwnd, a.aid, a.type, a.index, a.source)[0]
    return _watch_loop(get, a.hwnd.lower(), a.interval, a.for_s, a.max_events)


# ----------------------------------------------------------------------------
# Blind diff (line indexes/counts only)
# ----------------------------------------------------------------------------
def cmd_diff(a):
    ta = _resolve_text(a.a)
    tb = _resolve_text(a.b)
    ca, cb = canon(ta), canon(tb)
    la, lb = ca.split('\n'), cb.split('\n')
    sm = difflib.SequenceMatcher(None, la, lb, autojunk=False)
    changed, added, removed = [], [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == 'replace':
            changed.extend(range(i1, i2))
        elif tag == 'delete':
            removed.extend(range(i1, i2))
        elif tag == 'insert':
            added.extend(range(j1, j2))
    ea = len(EMAIL_RE.findall(ca))
    eb = len(EMAIL_RE.findall(cb))
    identical = (ca == cb)
    return {
        'ok': True, 'identical': identical, 'lines_a': len(la), 'lines_b': len(lb),
        'changed_count': len(changed), 'added_count': len(added), 'removed_count': len(removed),
        'changed_lines': changed[:a.max_lines], 'added_lines': added[:a.max_lines],
        'removed_lines': removed[:a.max_lines],
        'chars_a': len(ta), 'chars_b': len(tb), 'char_delta': len(tb) - len(ta),
        'emails_a': ea, 'emails_b': eb, 'email_delta': eb - ea,
        'sha256_a': sha256_hex(ca), 'sha256_b': sha256_hex(cb),
    }


# ----------------------------------------------------------------------------
# Human approval gate (GUI dialog; only the user can click Approve)
# ----------------------------------------------------------------------------
APPROVALS_DIR = os.path.join(TOOL_DIR, 'approvals')


def run_approval_dialog(message, timeout=60):
    rid = 'req_' + time.strftime('%Y%m%d_%H%M%S') + '_' + secrets.token_hex(4)
    script = os.path.join(TOOL_DIR, 'blind_approve.py')
    try:
        p = subprocess.run([sys.executable, script, '--message', str(message)[:500],
                            '--timeout', str(timeout), '--request-id', rid],
                           capture_output=True, timeout=float(timeout) + 20)
        out = p.stdout.decode('utf-8', errors='replace').strip()
        res = json.loads(out[out.find('{'):out.rfind('}') + 1])
    except Exception:
        res = {'ok': False, 'approved': False, 'error': 'approval_dialog_failed'}
    res.setdefault('request_id', rid)
    if res.get('approved'):
        os.makedirs(APPROVALS_DIR, exist_ok=True)
        with open(os.path.join(APPROVALS_DIR, rid + '.json'), 'w', encoding='utf-8') as f:
            json.dump({'request_id': rid, 'created': time.time(),
                       'message_sha256': sha256_hex(str(message)[:500]), 'approved': True}, f)
    return res


def cmd_request_approval(a):
    res = run_approval_dialog(a.message, a.timeout)
    if res.get('approved'):
        return {'ok': True, 'approved': True, 'request_id': res['request_id']}
    return {'ok': True, 'approved': False, 'request_id': res.get('request_id'),
            'error': 'denied_or_timeout'}


def consume_approval(rid):
    if not re.match(r'^req_[A-Za-z0-9_]+$', rid or ''):
        return {'ok': False, 'error': 'approval_invalid'}
    p = os.path.join(APPROVALS_DIR, rid + '.json')
    if not os.path.exists(p):
        return {'ok': False, 'error': 'approval_missing', 'approval': rid}
    try:
        with open(p, 'r', encoding='utf-8-sig') as f:
            meta = json.load(f)
    except Exception:
        return {'ok': False, 'error': 'approval_invalid'}
    age = time.time() - float(meta.get('created', 0))
    try:
        os.remove(p)
    except Exception:
        pass
    if not meta.get('approved'):
        return {'ok': False, 'error': 'approval_denied'}
    if age > 300:
        return {'ok': False, 'error': 'approval_expired'}
    return None


def approval_spec_from_args(a):
    rid = getattr(a, 'approval', None)
    if rid:
        return ('id', rid)
    msg = getattr(a, 'approve', None)
    if msg:
        return ('msg', msg, getattr(a, 'approve_timeout', 60))
    return None


def require_approval_obj(spec):
    if not spec:
        return None
    if spec[0] == 'id':
        return consume_approval(spec[1])
    res = run_approval_dialog(spec[1], spec[2] if len(spec) > 2 else 60)
    if not res.get('approved'):
        return {'ok': False, 'error': 'not_approved', 'request_id': res.get('request_id')}
    try:
        os.remove(os.path.join(APPROVALS_DIR, res['request_id'] + '.json'))
    except Exception:
        pass
    return None


# ----------------------------------------------------------------------------
# Safe preview popup & user picker window (content shown to user only)
# ----------------------------------------------------------------------------
def _run_view(args):
    script = os.path.join(TOOL_DIR, 'blind_view.py')
    p = subprocess.run([sys.executable, script] + args, capture_output=True, timeout=6 * 3600)
    out = p.stdout.decode('utf-8', errors='replace').strip()
    if not out:
        return None
    try:
        return json.loads(out[out.rfind('{'):out.rfind('}') + 1] if out.rfind('{') >= 0 else out)
    except Exception:
        return None


def cmd_show(a):
    args = ['show', a.slot]
    if a.line is not None:
        args += ['--line', str(a.line)]
    args += ['--start', str(a.start), '--chars', str(a.chars)]
    res = _run_view(args)
    if res is None:
        return {'ok': True, 'shown': True, 'slot': a.slot, 'method': 'subprocess'}
    if res.get('ok'):
        return {'ok': True, 'shown': True, 'slot': a.slot, 'chars_shown': res.get('chars_shown')}
    return res


def cmd_pick(a):
    res = _run_view(['pick', a.slot])
    if not res or not res.get('ok'):
        err = (res or {}).get('error', 'picker_cancelled')
        return {'ok': False, 'error': err, 'slot': a.slot}
    start, end = int(res.get('start', 0)), int(res.get('end', 0))
    text = canon(load_slot(a.slot))
    if start < 0 or end < start or end > len(text):
        return {'ok': False, 'error': 'picker_range_invalid'}
    sub = text[start:end]
    slot = save_slot(sub, a.slot_out, **_slot_opts(a))
    out = {'ok': True, 'slot': slot, 'parent': a.slot, 'picked_start': start, 'picked_end': end}
    out.update(text_meta(sub))
    return out


# ----------------------------------------------------------------------------
# Step runner / recipe (JSON list of blind steps, fail-fast, metadata report)
# ----------------------------------------------------------------------------
RECIPE_SAFE_KEYS = ('ok', 'error', 'slot', 'parent', 'chars', 'lines', 'nonempty_lines', 'sha256',
                    'match', 'verified', 'count', 'email_tokens', 'reader', 'label',
                    'clipboard_restored', 'pre_snapshot', 'identical', 'changed_count',
                    'added_count', 'removed_count', 'email_delta')


def _subst_recipe(v, results):
    if isinstance(v, str):
        def rep(m):
            idx = int(m.group(1))
            key = m.group(2)
            if idx < len(results) and isinstance(results[idx], dict) and key in results[idx]:
                return str(results[idx][key])
            return m.group(0)
        return re.sub(r'\{(\d+)\.([a-z_]+)\}', rep, v)
    if isinstance(v, list):
        return [_subst_recipe(x, results) for x in v]
    if isinstance(v, dict):
        return {k: _subst_recipe(x, results) for k, x in v.items()}
    return v


def cmd_recipe(a):
    with open(a.file, 'r', encoding='utf-8-sig') as f:
        recipe = json.load(f)
    if isinstance(recipe, dict):
        steps = recipe.get('steps', [])
        stop = bool(recipe.get('stop_on_error', True))
    elif isinstance(recipe, list):
        steps = recipe
        stop = True
    else:
        raise ValueError('recipe must be a JSON object with "steps" or a list of steps')
    steps = steps[:200]
    results = []
    safe = []
    failed = None
    ran = 0
    for i, step in enumerate(steps):
        if isinstance(step, dict) and 'argv' in step:
            argv = [str(x) for x in step['argv']]
        elif isinstance(step, dict) and 'cmd' in step:
            argv = [str(step['cmd'])] + [str(x) for x in step.get('args', [])]
        elif isinstance(step, list):
            argv = [str(x) for x in step]
        else:
            argv = []
        argv = _subst_recipe(argv, results)
        if not argv:
            r = {'ok': False, 'error': 'empty_step'}
        elif argv[0] in ('recipe', 'run-recipe', 'panic'):
            r = {'ok': False, 'error': 'step_command_not_allowed'}
        else:
            try:
                p = subprocess.run([sys.executable, os.path.abspath(__file__)] + argv,
                                   capture_output=True, timeout=a.timeout)
                out = p.stdout.decode('utf-8', errors='replace').strip()
                lines = [ln for ln in out.splitlines() if ln.strip()]
                last = lines[-1] if lines else ''
                if not last:
                    err = p.stderr.decode('utf-8', errors='replace').strip()
                    r = {'ok': False, 'error': 'step_no_output', 'detail': err[-200:]}
                else:
                    r = json.loads(last[last.find('{'):last.rfind('}') + 1])
            except Exception as e:
                r = {'ok': False, 'error': 'step_failed: ' + str(e)[:160]}
        ran += 1
        results.append(r)
        safe.append({'i': i, 'cmd': argv[0] if argv else '', 'args_count': max(0, len(argv) - 1),
                     'result': {k: r[k] for k in RECIPE_SAFE_KEYS if k in r}})
        if not r.get('ok'):
            failed = i
            if stop:
                break
    return {'ok': failed is None, 'steps_run': ran, 'steps_total': len(steps),
            'failed_step': failed, 'results': safe}


# ----------------------------------------------------------------------------
# Click-to-pick window, dashboard, global hotkeys
# ----------------------------------------------------------------------------
def cmd_pick_window(a):
    """Wait for the user to click any window; return its handle/title/rect."""
    deadline = time.time() + float(a.seconds)
    up_seen = not bool(user32.GetAsyncKeyState(0x01) & 0x8000)
    user32.WindowFromPoint.argtypes = [wintypes.POINT]
    user32.WindowFromPoint.restype = wintypes.HWND
    user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetAncestor.restype = wintypes.HWND
    while time.time() < deadline:
        down = bool(user32.GetAsyncKeyState(0x01) & 0x8000)
        if not down:
            up_seen = True
        elif up_seen:
            x, y = cursor_pos()
            time.sleep(0.04)
            pt = wintypes.POINT(x, y)
            h = user32.WindowFromPoint(pt)
            root = user32.GetAncestor(h, 2) if h else 0
            root = int(root or h or 0)
            up_seen = False
            if not root:
                continue
            title = win_title(root)
            if a.title and not re.search(a.title, title, re.I):
                continue
            return {'ok': True, 'hwnd': hex(root), 'title': title, 'class': win_class(root),
                    'pid': _pid_of_hwnd(root), 'at': [x, y], 'window': window_snapshot(root)}
        time.sleep(0.01)
    return {'ok': False, 'error': 'pick_window_timeout', 'seconds': a.seconds}


def cmd_dashboard(a):
    script = os.path.join(TOOL_DIR, 'blind_gui.py')
    p = subprocess.Popen([sys.executable, script])
    return {'ok': True, 'started': True, 'pid': p.pid, 'gui': 'blind_gui.py'}


def cmd_hotkeys(a):
    script = os.path.join(TOOL_DIR, 'blind_hotkeys.py')
    if not a.duration:
        p = subprocess.Popen([sys.executable, script], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
        return {'ok': True, 'started': True, 'pid': p.pid,
                'hotkeys': ['ctrl+alt+b capture clipboard', 'ctrl+alt+v paste last slot',
                            'ctrl+alt+p panic']}
    try:
        p = subprocess.run([sys.executable, script, '--duration', str(a.duration)],
                           capture_output=True, timeout=float(a.duration) + 20)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'hotkeys_timeout'}
    out = p.stdout.decode('utf-8', errors='replace').strip().splitlines()
    events = []
    for ln in out:
        try:
            events.append(json.loads(ln))
        except Exception:
            pass
    last = events[-1] if events else {'ok': False, 'error': 'hotkeys_failed',
                                      'stderr': p.stderr.decode('utf-8', errors='replace')[:300]}
    return {'ok': p.returncode == 0, 'events': len(events), 'last': last,
            'registered': next((e for e in events if e.get('event') == 'registered'), None),
            'log': 'hotkeys.log'}


# ----------------------------------------------------------------------------
# Audit log viewer
# ----------------------------------------------------------------------------
def cmd_audit(a):
    if not os.path.exists(AUDIT_PATH):
        return {'ok': True, 'count': 0, 'entries': []}
    with open(AUDIT_PATH, 'r', encoding='utf-8', errors='replace') as f:
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
    entries = []
    for ln in lines[-a.tail:]:
        try:
            entries.append(json.loads(ln))
        except Exception:
            entries.append({'parse_error': True})
    return {'ok': True, 'count': len(entries), 'total': len(lines), 'entries': entries}


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog='blind.py', description='Blind access tool: operate on text without exposing it.')
    sub = p.add_subparsers(dest='cmd', required=True)

    def add_approval(s):
        s.add_argument('--approval', help='approved request id from request-approval')
        s.add_argument('--approve', metavar='MESSAGE', help='show user approval dialog for MESSAGE before acting')
        s.add_argument('--approve-timeout', type=float, default=600)

    s = sub.add_parser('windows', help='list visible windows (titles only)')
    s.add_argument('--title', help='regex filter on title')
    s.set_defaults(func=cmd_windows)

    s = sub.add_parser('read-file', help='read a file into the encrypted vault; prints metadata only')
    s.add_argument('path')
    s.add_argument('--slot')
    s.add_argument('--encoding', default='auto')
    s.add_argument('--reader', choices=['auto', 'text', 'docx', 'xlsx', 'pptx', 'pdf', 'ocr'], default='auto',
                   help='pluggable reader: text (default), docx/xlsx/pptx, pdf, ocr (image)')
    s.add_argument('--ttl', type=float, help='expire this slot after N minutes')
    s.add_argument('--label', help='optional short label stored in slot metadata')
    s.set_defaults(func=cmd_read_file)

    s = sub.add_parser('read-window', help='read a window/control text into the vault; prints metadata only')
    s.add_argument('hwnd')
    s.add_argument('--aid', help='automation id (regex)')
    s.add_argument('--type', help='control type(s), e.g. Edit,Document')
    s.add_argument('--index', type=int, default=0)
    s.add_argument('--source', choices=['auto', 'value', 'text'], default='auto')
    s.add_argument('--slot')
    s.add_argument('--ttl', type=float, help='expire this slot after N minutes')
    s.add_argument('--label', help='optional short label stored in slot metadata')
    s.set_defaults(func=cmd_read_window)

    s = sub.add_parser('read-explorer', help='read item names of an Explorer/List window into the vault (metadata only)')
    s.add_argument('hwnd')
    s.add_argument('--slot')
    s.add_argument('--max', type=int, default=2000)
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    s.set_defaults(func=cmd_read_explorer)

    s = sub.add_parser('stats', help='numeric statistics of a slot (email counts, line stats)')
    s.add_argument('slot')
    s.set_defaults(func=cmd_stats)

    s = sub.add_parser('lines', help='per-line metadata (index, length, email count); no text')
    s.add_argument('slot')
    s.add_argument('--start', type=int, default=0)
    s.add_argument('--limit', type=int, default=20)
    s.add_argument('--nonempty', action='store_true')
    s.set_defaults(func=cmd_lines)

    s = sub.add_parser('slice', help='cut a sub-range of a slot into a new slot')
    s.add_argument('slot')
    s.add_argument('--line', type=int)
    s.add_argument('--lines')
    s.add_argument('--chars')
    s.add_argument('--slot', dest='slot_out')
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    s.set_defaults(func=cmd_slice)

    s = sub.add_parser('mask', help='print irreversible gibberish of a slot (letters/digits randomized)')
    s.add_argument('slot')
    s.add_argument('--line', type=int)
    s.add_argument('--start', type=int, default=0)
    s.add_argument('--chars', type=int, default=300)
    s.add_argument('--seed', default='')
    s.add_argument('--mode', choices=['gibberish', 'shape', 'stars', 'summary'], default='gibberish',
                   help='gibberish (random letters), shape (letters=x, digits=0), stars (****), summary (per-line counts)')
    s.set_defaults(func=cmd_mask)

    s = sub.add_parser('compare', help='compare two slots (or @clip / @file:PATH); prints match + first diff')
    s.add_argument('a')
    s.add_argument('b')
    s.add_argument('--norm', choices=['newline', 'strip', 'trimlines', 'raw'], default='newline')
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser('clip-write', help='put a slot onto the clipboard, verify by readback')
    s.add_argument('slot')
    s.add_argument('--line', type=int)
    s.add_argument('--transform', choices=['raw', 'lf', 'crlf', 'strip', 'trimlines'], default='raw')
    add_approval(s)
    s.set_defaults(func=cmd_clip_write)

    s = sub.add_parser('clip-read', help='capture clipboard text into the vault; prints metadata only')
    s.add_argument('--slot')
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    s.set_defaults(func=cmd_clip_read)

    s = sub.add_parser('clip-verify', help='compare current clipboard against a slot')
    s.add_argument('slot')
    s.set_defaults(func=cmd_clip_verify)

    s = sub.add_parser('clip-save', help='remember current clipboard text in the vault (metadata only)')
    s.add_argument('--slot')
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    s.set_defaults(func=cmd_clip_save)

    s = sub.add_parser('clip-restore', help='put a saved clipboard slot back onto the clipboard (verified)')
    s.add_argument('slot')
    s.set_defaults(func=cmd_clip_restore)

    s = sub.add_parser('clip-clear', help='empty the clipboard')
    s.set_defaults(func=cmd_clip_clear)

    s = sub.add_parser('paste', help='write slot to clipboard, focus hwnd, Ctrl+V once, optionally verify target; restores previous clipboard text')
    s.add_argument('hwnd')
    s.add_argument('slot')
    s.add_argument('--line', type=int)
    s.add_argument('--x', type=int)
    s.add_argument('--y', type=int)
    s.add_argument('--transform', choices=['raw', 'lf', 'crlf', 'strip', 'trimlines'], default='raw')
    s.add_argument('--verify-aid')
    s.add_argument('--verify-type')
    s.add_argument('--verify-index', type=int, default=0)
    s.add_argument('--verify-norm', choices=['newline', 'strip', 'trimlines', 'raw'], default='strip')
    s.add_argument('--guard', help='guard name: verify window (and point) before pasting')
    s.add_argument('--leave-clipboard', action='store_true', help='do NOT restore previous clipboard text after paste')
    s.add_argument('--wait', type=float, default=0.6)
    add_approval(s)
    s.set_defaults(func=cmd_paste)

    s = sub.add_parser('key', help='focus hwnd and send key chords, e.g. ctrl+a ctrl+c')
    s.add_argument('hwnd')
    s.add_argument('chords', nargs='+')
    s.add_argument('--guard', help='guard name: verify window before sending keys')
    add_approval(s)
    s.set_defaults(func=cmd_key)

    s = sub.add_parser('type', help='focus hwnd and type unicode text from a slot (or literal)')
    s.add_argument('hwnd')
    s.add_argument('--slot')
    s.add_argument('--literal')
    s.add_argument('--guard', help='guard name: verify window before typing')
    add_approval(s)
    s.set_defaults(func=cmd_type)

    s = sub.add_parser('click', help='focus hwnd and left-click at screen x y')
    s.add_argument('hwnd')
    s.add_argument('x', type=int)
    s.add_argument('y', type=int)
    s.add_argument('--guard', help='guard name: verify window and guarded element before clicking')
    add_approval(s)
    s.set_defaults(func=cmd_click)

    s = sub.add_parser('triple', help='focus hwnd and triple-click at screen x y without moving')
    s.add_argument('hwnd')
    s.add_argument('x', type=int)
    s.add_argument('y', type=int)
    s.add_argument('--gap', type=float, default=35)
    s.add_argument('--guard', help='guard name: verify window and guarded element before clicking')
    add_approval(s)
    s.set_defaults(func=cmd_triple)

    s = sub.add_parser('guard-set', help='snapshot a window (and optionally a point/element) as a guard')
    s.add_argument('name')
    s.add_argument('hwnd')
    s.add_argument('--at', help='X,Y point; guard records the sanitized element under it')
    s.add_argument('--expect-title', help='regex the current title must match')
    s.set_defaults(func=cmd_guard_set)

    s = sub.add_parser('guard-check', help='check a window still matches its guard snapshot')
    s.add_argument('name')
    s.add_argument('--at', help='X,Y point to also check against the guarded element')
    s.set_defaults(func=cmd_guard_check)

    s = sub.add_parser('guard-list', help='list guards')
    s.set_defaults(func=cmd_guard_list)

    s = sub.add_parser('guard-clear', help='delete a guard (or * for all)')
    s.add_argument('name')
    s.set_defaults(func=cmd_guard_clear)

    s = sub.add_parser('focus', help='activate a window')
    s.add_argument('hwnd')
    s.set_defaults(func=cmd_focus)

    s = sub.add_parser('elements', help='list UIA element metadata (names redacted unless UI labels)')
    s.add_argument('hwnd')
    s.add_argument('--aid')
    s.add_argument('--type')
    s.add_argument('--name-regex')
    s.add_argument('--max', type=int, default=400)
    s.set_defaults(func=cmd_elements)

    s = sub.add_parser('focused', help='describe the focused UIA element (redacted)')
    s.set_defaults(func=cmd_focused)

    s = sub.add_parser('selection', help='report TextPattern selection state (degenerate only)')
    s.add_argument('hwnd')
    s.set_defaults(func=cmd_selection)

    s = sub.add_parser('map', help='content-blind layout map of a window: controls, UI labels, rects, centers')
    s.add_argument('hwnd')
    s.add_argument('--type', help='CSV of control types, e.g. Edit,Button,ComboBox,Hyperlink,Text,Group')
    s.add_argument('--show', type=int, default=150, help='max elements to print (after filtering/sorting)')
    s.add_argument('--max-raw', type=int, default=5000)
    s.add_argument('--all', action='store_true', help='include offscreen/hidden elements')
    s.add_argument('--sort', choices=['pos', 'doc'], default='pos')
    s.set_defaults(func=cmd_map)

    s = sub.add_parser('locate', help='find controls by safe UI label / role / automation id (returns rect + center)')
    s.add_argument('hwnd')
    s.add_argument('--label', help='regex on sanitized UI label only')
    s.add_argument('--role', help='textbox|document|combobox|button|link|text|group|...')
    s.add_argument('--aid', help='regex on automationId')
    s.add_argument('--type', help='CSV of raw control types')
    s.add_argument('--limit', type=int, default=20)
    s.add_argument('--max-raw', type=int, default=5000)
    s.set_defaults(func=cmd_locate)

    s = sub.add_parser('slots', help='list vault slots with metadata')
    s.set_defaults(func=cmd_slots)

    s = sub.add_parser('slot-info', help='show metadata for one slot')
    s.add_argument('slot')
    s.set_defaults(func=cmd_slot_info)

    s = sub.add_parser('prune', help='delete expired / previous-boot slots')
    s.set_defaults(func=cmd_prune)

    s = sub.add_parser('panic', help='clear vault+snapshots+guards, wipe clipboard, close blind scratch windows')
    s.add_argument('--close-titles', help='regex of extra window titles to close')
    s.set_defaults(func=cmd_panic)

    s = sub.add_parser('duplicates', help='find duplicate emails and duplicate lines (counts/indexes only)')
    s.add_argument('slot')
    s.add_argument('--limit', type=int, default=20)
    s.set_defaults(func=cmd_duplicates)

    s = sub.add_parser('check-emails', help='address sanity report: valid-looking, malformed, duplicate, missing')
    s.add_argument('slot')
    s.set_defaults(func=cmd_check_emails)

    s = sub.add_parser('snapshot', help='save an encrypted snapshot of a slot (undo point)')
    s.add_argument('slot')
    s.add_argument('--name')
    s.add_argument('--label')
    s.set_defaults(func=cmd_snapshot)

    s = sub.add_parser('snapshots', help='list snapshots (metadata only)')
    s.set_defaults(func=cmd_snapshots)

    s = sub.add_parser('restore', help='restore a snapshot to a slot, file, or window (hash-verified)')
    s.add_argument('name')
    s.add_argument('--to-slot')
    s.add_argument('--to-file')
    s.add_argument('--to-window')
    s.add_argument('--x', type=int)
    s.add_argument('--y', type=int)
    s.add_argument('--guard')
    s.add_argument('--verify-aid')
    s.add_argument('--verify-type')
    s.add_argument('--verify-index', type=int, default=0)
    s.add_argument('--verify-norm', choices=['newline', 'strip', 'trimlines', 'raw'], default='strip')
    s.add_argument('--wait', type=float, default=0.6)
    s.add_argument('--leave-clipboard', action='store_true')
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    add_approval(s)
    s.set_defaults(func=cmd_restore)

    s = sub.add_parser('watch-file', help='watch a file; print metadata event when its hash changes')
    s.add_argument('path')
    s.add_argument('--interval', type=float, default=0.5)
    s.add_argument('--for', dest='for_s', type=float, default=0.0)
    s.add_argument('--max-events', type=int, default=0)
    s.set_defaults(func=cmd_watch_file)

    s = sub.add_parser('watch-window', help='watch a window/control text; print metadata event when its hash changes')
    s.add_argument('hwnd')
    s.add_argument('--aid')
    s.add_argument('--type')
    s.add_argument('--index', type=int, default=0)
    s.add_argument('--source', choices=['auto', 'value', 'text'], default='auto')
    s.add_argument('--interval', type=float, default=1.0)
    s.add_argument('--for', dest='for_s', type=float, default=0.0)
    s.add_argument('--max-events', type=int, default=0)
    s.set_defaults(func=cmd_watch_window)

    s = sub.add_parser('diff', help='blind diff: changed/added/removed line counts/indexes and email delta (no text)')
    s.add_argument('a')
    s.add_argument('b')
    s.add_argument('--max-lines', type=int, default=200)
    s.set_defaults(func=cmd_diff)

    s = sub.add_parser('request-approval', help='show a modal Approve/Deny dialog to the user; returns request_id')
    s.add_argument('message')
    s.add_argument('--timeout', type=float, default=600)
    s.set_defaults(func=cmd_request_approval)

    s = sub.add_parser('show', help='safe preview popup: show slot content on screen to the user only (never printed)')
    s.add_argument('slot')
    s.add_argument('--line', type=int)
    s.add_argument('--start', type=int, default=0)
    s.add_argument('--chars', type=int, default=0, help='max chars to show (0 = whole slot)')
    s.set_defaults(func=cmd_show)

    s = sub.add_parser('pick', help='user picker: user selects a range in a popup; returns only slot metadata')
    s.add_argument('slot')
    s.add_argument('--slot', dest='slot_out')
    s.add_argument('--ttl', type=float)
    s.add_argument('--label')
    s.set_defaults(func=cmd_pick)

    s = sub.add_parser('recipe', help='run a JSON recipe of blind steps; fail-fast; metadata report only')
    s.add_argument('file')
    s.add_argument('--timeout', type=float, default=120)
    s.set_defaults(func=cmd_recipe)

    s = sub.add_parser('audit', help='show the last N audit-log records (metadata only)')
    s.add_argument('--tail', type=int, default=30)
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser('pick-window', help='click-to-pick: waits for the user to click a window; returns hwnd/title/rect')
    s.add_argument('--seconds', type=float, default=30)
    s.add_argument('--title', help='regex the clicked window title must match')
    s.set_defaults(func=cmd_pick_window)

    s = sub.add_parser('dashboard', help='launch the blind dashboard GUI (metadata only)')
    s.set_defaults(func=cmd_dashboard)

    s = sub.add_parser('hotkeys', help='start global hotkeys Ctrl+Alt+B capture / Ctrl+Alt+V paste / Ctrl+Alt+P panic')
    s.add_argument('--duration', type=float, default=0.0, help='run for N seconds then exit (0 = background)')
    s.set_defaults(func=cmd_hotkeys)

    return p


def main():
    parser = build_parser()
    a = parser.parse_args()
    cmd_name = getattr(a, 'cmd', '')
    try:
        res = a.func(a)
    except Exception as e:
        res = {'ok': False, 'error': str(e)[:400]}
    if not isinstance(res, dict):
        res = {'ok': False, 'error': 'non_dict_result'}
    if cmd_name != 'audit':
        audit_write(cmd_name, res)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get('ok', False) else 1


if __name__ == '__main__':
    sys.exit(main())
