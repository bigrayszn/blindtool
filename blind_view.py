"""Safe preview popup / user picker window.

Content is shown ONLY on screen to the user. This process prints just metadata
(no text) to stdout: for `show`, {shown, chars_shown}; for `pick`, the selected
character range and its counts. The caller (blind.py) slices the slot itself.
"""
import argparse
import json
import os
import re
import sys
import tkinter as tk
from tkinter import ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blind as bt  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument('mode', choices=['show', 'pick'])
p.add_argument('slot')
p.add_argument('--line', type=int)
p.add_argument('--start', type=int, default=0)
p.add_argument('--chars', type=int, default=300)
a = p.parse_args()

try:
    raw = bt.load_slot(a.slot)
except Exception as e:
    print(json.dumps({'ok': False, 'error': str(e)[:200]}))
    sys.exit(0)

text = bt.canon(raw)
lines = text.split('\n')

if a.mode == 'show':
    if a.line is not None:
        if a.line < 0 or a.line >= len(lines):
            print(json.dumps({'ok': False, 'error': 'line_out_of_range'}))
            sys.exit(0)
        seg = lines[a.line]
        display = seg[a.start:a.start + a.chars] if a.chars else seg[a.start:]
    else:
        display = text[a.start:a.start + a.chars] if a.chars else text[a.start:]
    title = 'BLIND preview - ' + a.slot
else:
    display = text
    title = 'BLIND picker - ' + a.slot

root = tk.Tk()
root.title(title)
root.geometry('900x620+120+90')
try:
    root.attributes('-topmost', True)
except Exception:
    pass
root.lift()

if a.mode == 'pick':
    hint = tk.Label(root, text='Select a line with the mouse, then click "Use selection". '
                               '(Content is shown to you only; the tool gets just the range.)',
                    font=('Segoe UI', 9), anchor='w', justify='left', wraplength=860)
    hint.pack(fill='x', padx=8, pady=(8, 4))

frame = tk.Frame(root)
frame.pack(fill='both', expand=True, padx=8, pady=4)
sb = tk.Scrollbar(frame, orient='vertical')
sb.pack(side='right', fill='y')
sbx = tk.Scrollbar(frame, orient='horizontal')
sbx.pack(side='bottom', fill='x')
tw = tk.Text(frame, wrap='none', font=('Consolas', 10), yscrollcommand=sb.set, xscrollcommand=sbx.set,
             undo=False, insertwidth=0)
tw.pack(side='left', fill='both', expand=True)
sb.config(command=tw.yview)
sbx.config(command=tw.xview)
tw.insert('1.0', display)
tw.tag_config('sel', background='#3399ff', foreground='white')
if a.mode == 'pick':
    tw.bind('<Key>', lambda e: 'break')  # read-only, but mouse selection still works
    tw.focus_set()
else:
    tw.config(state='disabled')

result = {'ok': True}


def abs_pos(line_no, col):
    line_no = max(0, min(line_no, len(lines) - 1))
    base = sum(len(l) + 1 for l in lines[:line_no]) if line_no else 0
    col = max(0, min(col, len(lines[line_no])))
    return base + col


def current_range():
    try:
        first = tw.index('sel.first')
        last = tw.index('sel.last')
    except tk.TclError:
        return None
    fl, fc = (int(x) for x in first.split('.'))
    ll, lc = (int(x) for x in last.split('.'))
    s = abs_pos(fl - 1, fc)
    e = abs_pos(ll - 1, lc)
    return s, e


def finish_pick():
    rng = current_range()
    if not rng or rng[1] <= rng[0]:
        status.config(text='Nothing selected - drag over the text (or double-click a line) first.')
        return
    s, e = rng
    sub = text[s:e]
    result.update({'ok': True, 'start': s, 'end': e, 'chars': len(sub),
                   'lines': len(sub.split('\n')),
                   'nonempty_lines': sum(1 for l in sub.split('\n') if l.strip()),
                   'emails': len(bt.EMAIL_RE.findall(sub))})
    root.destroy()


def finish_cancel():
    result.clear()
    result.update({'ok': False, 'error': 'picker_cancelled'})
    root.destroy()


if a.mode == 'pick':
    def on_dblclick(event):
        idx = tw.index('@%d,%d' % (event.x, event.y))
        ln = idx.split('.')[0]
        tw.tag_remove('sel', '1.0', 'end')
        tw.tag_add('sel', ln + '.0', ln + '.end')
        status.config(text='Selected line %s (%d chars shown)' % (ln, len(tw.get(ln + '.0', ln + '.end'))))

    def on_btn_release(event):
        rng = current_range()
        if rng:
            status.config(text='Selected %d characters. Click "Use selection".' % max(0, rng[1] - rng[0]))

    tw.bind('<Double-Button-1>', on_dblclick)
    tw.bind('<ButtonRelease-1>', on_btn_release)
    bar = tk.Frame(root)
    bar.pack(fill='x', padx=8, pady=8)
    use_btn = tk.Button(bar, text='Use selection', width=16, height=2, command=finish_pick,
                        font=('Segoe UI', 10, 'bold'))
    use_btn.pack(side='right', padx=4)
    tk.Button(bar, text='Cancel', width=10, height=2, command=finish_cancel).pack(side='right', padx=4)
    status = tk.Label(bar, text='No selection yet.', font=('Segoe UI', 9), anchor='w')
    status.pack(side='left', fill='x', expand=True)
    root.protocol('WM_DELETE_WINDOW', finish_cancel)
    root.bind('<Escape>', lambda e: finish_cancel())
    auto_ms = os.environ.get('BLIND_VIEW_AUTOCLOSE_MS')
    autosel = os.environ.get('BLIND_VIEW_AUTOSELECT')
    if autosel and '-' in autosel:
        x, y = autosel.split('-', 1)
        try:
            tw.tag_add('sel', x, y)
            tw.see(x)
        except tk.TclError:
            pass
    if auto_ms:
        try:
            ms = int(auto_ms)
        except Exception:
            ms = 400
        if autosel:
            root.after(max(50, ms - 100), finish_pick)
        else:
            root.after(ms, finish_cancel)
else:
    bar = tk.Frame(root)
    bar.pack(fill='x', padx=8, pady=8)
    tk.Button(bar, text='Close', width=12, height=2, command=root.destroy).pack(side='right')
    root.bind('<Escape>', lambda e: root.destroy())
    result.update({'ok': True, 'shown': True, 'chars_shown': len(display)})
    auto_ms = os.environ.get('BLIND_VIEW_AUTOCLOSE_MS')
    if auto_ms:
        try:
            root.after(int(auto_ms), root.destroy)
        except Exception:
            root.after(400, root.destroy)

root.mainloop()
print(json.dumps(result, ensure_ascii=False))
sys.exit(0)
