"""Blind dashboard (Tk): buttons for the common blind-tool actions.
It only runs blind.py commands and displays their metadata JSON (never raw
content). `Show`/`Pick` open the separate view window for the user's eyes only."""
import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
BLIND = [sys.executable, os.path.join(TOOL_DIR, 'blind.py')]
VIEW = [sys.executable, os.path.join(TOOL_DIR, 'blind_view.py')]

root = tk.Tk()
root.title('BLIND dashboard')
root.geometry('900x680+140+80')

frm = tk.Frame(root)
frm.pack(fill='x', padx=10, pady=8)
fields = {}
for i, (key, label, default) in enumerate([
        ('slot', 'Slot', 's1'), ('other', 'Other slot / @clip / @file:', ''),
        ('path', 'File path', ''), ('hwnd', 'Window hwnd', ''),
        ('x', 'X', ''), ('y', 'Y', '')]):
    tk.Label(frm, text=label, font=('Segoe UI', 9)).grid(row=i, column=0, sticky='e', padx=(0, 4), pady=2)
    e = tk.Entry(frm, width=80, font=('Consolas', 10))
    e.insert(0, default)
    e.grid(row=i, column=1, sticky='we', pady=2)
    fields[key] = e
frm.columnconfigure(1, weight=1)

out = tk.Text(root, height=24, font=('Consolas', 9), wrap='word', state='disabled')
out.pack(fill='both', expand=True, padx=10, pady=(4, 8))


def show_log(text):
    out.config(state='normal')
    out.insert('end', text + '\n')
    out.see('end')
    out.config(state='disabled')


def val(k):
    return fields[k].get().strip()


def run_async(label, args):
    show_log('> ' + label + ' ' + ' '.join(args))

    def work():
        try:
            p = subprocess.run(BLIND + args, capture_output=True, timeout=300)
            text = p.stdout.decode('utf-8', errors='replace').strip()
            err = p.stderr.decode('utf-8', errors='replace').strip()
            shown = text if text else (err or ('exit %d' % p.returncode))
        except Exception as e:
            shown = json.dumps({'ok': False, 'error': str(e)[:200]})
        root.after(0, lambda: show_log(shown))

    threading.Thread(target=work, daemon=True).start()


def need(*keys):
    missing = [k for k in keys if not val(k)]
    if missing:
        show_log('Missing field(s): ' + ', '.join(missing))
        return False
    return True


def do_read_file():
    if need('path'):
        args = ['read-file', val('path')]
        if val('slot'):
            args += ['--slot', val('slot')]
        run_async('read-file', args)


def do_read_window():
    if need('hwnd'):
        args = ['read-window', val('hwnd')]
        if val('slot'):
            args += ['--slot', val('slot')]
        run_async('read-window', args)


def do_read_explorer():
    if need('hwnd'):
        args = ['read-explorer', val('hwnd')]
        if val('slot'):
            args += ['--slot', val('slot')]
        run_async('read-explorer', args)


def do_show():
    if not need('slot'):
        return
    slot = val('slot')
    show_log('> opening preview window for slot ' + slot)

    def work():
        p = subprocess.run(VIEW + ['show', slot], capture_output=True, timeout=3600)
        text = p.stdout.decode('utf-8', errors='replace').strip()
        root.after(0, lambda: show_log(text or 'preview closed'))

    threading.Thread(target=work, daemon=True).start()


def do_pick():
    if not need('slot'):
        return
    slot = val('slot')
    out_slot = slot + '_pick'
    show_log('> opening picker window for slot ' + slot)

    def work():
        p = subprocess.run(VIEW + ['pick', slot], capture_output=True, timeout=3600)
        text = p.stdout.decode('utf-8', errors='replace').strip()
        try:
            r = json.loads(text[text.rfind('{'):text.rfind('}') + 1])
        except Exception:
            r = {'ok': False, 'error': 'picker_failed'}
        if r.get('ok'):
            args = ['slice', slot, '--chars', '%d:%d' % (r['start'], r['end']), '--slot', out_slot]
            p2 = subprocess.run(BLIND + args, capture_output=True, timeout=120)
            text2 = p2.stdout.decode('utf-8', errors='replace').strip()
            root.after(0, lambda: show_log('> pick -> ' + out_slot + '\n' + text2))
        else:
            root.after(0, lambda: show_log(text))

    threading.Thread(target=work, daemon=True).start()


def do_compare():
    if need('slot', 'other'):
        run_async('compare', ['compare', val('slot'), val('other')])


def do_copy():
    if need('slot'):
        run_async('clip-write', ['clip-write', val('slot')])


def do_paste():
    if need('hwnd', 'slot'):
        args = ['paste', val('hwnd'), val('slot')]
        if val('x') and val('y'):
            args += ['--x', val('x'), '--y', val('y')]
        run_async('paste', args)


def do_verify():
    if need('slot'):
        run_async('clip-verify', ['clip-verify', val('slot')])


def do_mask():
    if need('slot'):
        run_async('mask', ['mask', val('slot'), '--chars', '400', '--mode', 'gibberish'])


def do_slots():
    run_async('slots', ['slots'])


def do_panic():
    if not messagebox.askyesno('Panic', 'Clear the vault, snapshots, guards and clipboard, and close blind windows?'):
        return
    run_async('panic', ['panic'])


btns = tk.Frame(root)
btns.pack(fill='x', padx=10)
button_defs = [
    ('Read File', do_read_file), ('Read Window', do_read_window), ('Read Explorer', do_read_explorer),
    ('Show preview', do_show), ('Pick line', do_pick), ('Compare', do_compare),
    ('Copy to clip', do_copy), ('Paste', do_paste), ('Verify clip', do_verify),
    ('Mask', do_mask), ('Slots', do_slots), ('PANIC', do_panic),
]
for i, (label, fn) in enumerate(button_defs):
    tk.Button(btns, text=label, width=14, height=1, command=fn,
              font=('Segoe UI', 9, 'bold' if label == 'PANIC' else 'normal')).grid(
        row=i // 6, column=i % 6, padx=2, pady=2, sticky='we')
for c in range(6):
    btns.columnconfigure(c, weight=1)

show_log('Blind dashboard ready. Only metadata is logged here; preview windows show content to you only.')
root.protocol('WM_DELETE_WINDOW', root.destroy)
auto_ms = os.environ.get('BLIND_GUI_AUTOCLOSE_MS')
if auto_ms:
    try:
        root.after(int(auto_ms), root.destroy)
    except Exception:
        pass
root.mainloop()
