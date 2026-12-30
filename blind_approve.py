"""Human approval gate dialog (Tk). Only a real mouse click on Approve
produces approved:true. Default button is Deny; closing or timeout denies."""
import argparse
import json
import sys
import time
import tkinter as tk

p = argparse.ArgumentParser()
p.add_argument('--message', default='Approve this action?')
p.add_argument('--timeout', type=float, default=600.0)
p.add_argument('--request-id', default='')
a = p.parse_args()

res = {'ok': True, 'approved': False, 'request_id': a.request_id, 'timeout': False}
deadline = time.time() + max(0.1, float(a.timeout))

root = tk.Tk()
root.title('APPROVAL REQUIRED - blind tool')
try:
    root.attributes('-topmost', True)
except Exception:
    pass
root.geometry('600x270+220+180')
root.resizable(False, False)
try:
    root.grab_set()
except Exception:
    pass

header = tk.Label(root, text='The assistant is asking for your approval:',
                  font=('Segoe UI', 11, 'bold'))
header.pack(pady=(18, 6))
msg = tk.Label(root, text=a.message[:500], font=('Segoe UI', 11), wraplength=540,
               justify='left', bg='#fff8dc', relief='groove', padx=10, pady=10)
msg.pack(padx=20, fill='x')
lbl_time = tk.Label(root, text='', font=('Segoe UI', 9))
lbl_time.pack(pady=(8, 4))


def approve():
    res['approved'] = True
    root.destroy()


def deny():
    res['approved'] = False
    root.destroy()


btns = tk.Frame(root)
btns.pack(pady=10)
b_deny = tk.Button(btns, text='Deny', width=14, height=2, command=deny, font=('Segoe UI', 10, 'bold'))
b_deny.pack(side='left', padx=12)
b_ok = tk.Button(btns, text='Approve', width=14, height=2, command=approve, font=('Segoe UI', 10, 'bold'))
b_ok.pack(side='left', padx=12)
b_deny.focus_set()
root.bind('<Escape>', lambda e: deny())
root.protocol('WM_DELETE_WINDOW', deny)


def tick():
    rem = deadline - time.time()
    if rem <= 0:
        res['timeout'] = True
        root.destroy()
        return
    lbl_time.config(text='Auto-deny in %.0f seconds' % rem)
    root.after(100, tick)


root.after(50, tick)
root.mainloop()
print(json.dumps(res))
sys.exit(0)
