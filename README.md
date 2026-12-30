# Blindtool

**Version 1.0.0** · [CHANGELOG.md](CHANGELOG.md) · MIT License

**Eyes and hands for private text — without showing the AI what it says.**

Blindtool lets an AI assistant read, compare, search, copy, paste and verify
files and Windows desktop apps while receiving only **metadata**: lengths, line
counts, SHA-256 hashes, email counts, and pass/fail checks. The real text stays
inside Blindtool and a Windows DPAPI-encrypted vault. Raw content is never
printed to chat, and there is no `reveal` command.

By Ray Bekson ([bigrayszn](https://github.com/bigrayszn)).

```
+--------------------------------------------------------------------------+
|  WHAT THE ASSISTANT SEES            WHAT BLINDTOOL DOES                  |
|  chars, lines, SHA-256, counts      reads files and desktop windows      |
|  match / verified: true             copies, pastes, clicks, types        |
|  gibberish or <content len=N>       guards windows, gates risky actions  |
+--------------------------------------------------------------------------+
|  WHAT STAYS HIDDEN: raw text. The user can see it on screen in show/pick |
|  windows; the assistant only gets metadata back.                         |
+--------------------------------------------------------------------------+
```

The only text-shaped outputs are:

- `mask` — irreversible gibberish, character shapes, stars, or a line summary.
- `show` and `pick` windows — display content **on screen to the user only**;
  the assistant still receives just metadata and range indexes.

## Requirements

- Windows 10 or 11 (uses DPAPI and UI Automation).
- Python 3.10+ with Tk (included with the standard Windows Python installer).
- PowerShell (included with Windows).
- Optional: `pypdf` for PDFs, Tesseract for OCR.

## Quick start

```powershell
git clone https://github.com/bigrayszn/blindtool.git
cd blindtool
pip install -r requirements.txt

.\blind.cmd --help
.\blind.cmd windows
.\blind.cmd read-file .\notes.txt --slot notes
.\blind.cmd stats notes
.\blind.cmd show notes
```

Or run the module directly:

```powershell
python blind.py read-file notes.txt --slot notes
```

The dashboard and panic button have one-click wrappers:

```powershell
.\dashboard.cmd
.\panic.cmd
```

## Files

- `blind.py` — CLI (all commands)
- `blind.cmd` — wrapper: `blind.cmd <command> ...`
- `blind_view.py` — safe preview popup (`show`) and user picker (`pick`) GUI
- `blind_approve.py` — modal Approve/Deny approval dialog
- `blind_gui.py` — Blindtool dashboard GUI (metadata only)
- `blind_hotkeys.py` — global hotkey listener (`Ctrl+Alt+B` / `V` / `P`)
- `blind_mcp.py` — MCP stdio server (`blindtool-core`) wrapper around `blind.py`
- `uia_ops.ps1` — UI Automation bridge (read, element metadata, selection,
  element-at-point guard, window list text)
- `requirements.txt` — optional PDF dependency
- `vault/` — DPAPI-encrypted slots + `.meta.json` (never read directly)
- `snapshots/` — DPAPI-encrypted undo snapshots
- `guards/` — window guard snapshots (titles/rects/element signatures)
- `approvals/` — pending one-time approval records (consumed on use)
- `audit.log` — metadata-only audit trail (one JSON line per command)
- `hotkeys.log` — metadata-only hotkey log

Runtime folders and logs are created on first use and are ignored by git.

## Commands

Run `python blind.py <command> --help` for details. Every command appends a
metadata-only record to `audit.log`.

### MCP server
- `python blind_mcp.py` — start the `blindtool-core` stdio MCP server (18 tools,
  same commands as below with metadata-only replies). See
  [MCP server](#mcp-server-blindtool-core) for setup.

### Inspect (read-only)
- `windows [--title REGEX]` — list visible windows (title/handle/pid).
- `focused` — describe focused UIA control (names redacted).
- `elements HWND [--type T] [--aid REGEX] [--name-regex R] [--max N]` —
  element metadata; button/UI labels shown, content-like names redacted.
- `selection HWND` — TextPattern selection state (degenerate flag only).
- `map HWND [--type CSV] [--show N] [--max-raw N] [--all] [--sort pos|doc]` —
  **content-blind layout map** of a whole window/app: every control as
  `{role, label, aid, rect, center, enabled, content, value_length}`. UI labels
  (buttons, links, known phrases like `Add Bcc recipients`, `BCC recipients`,
  `Send`, `Compose`) are shown; values and content-like names are replaced by
  `<content len=N>`; `content: true` marks boxes that hold private text.
- `locate HWND (--label REGEX | --role ROLE | --aid REGEX) [--type CSV] [--limit N]` —
  find controls by sanitized UI label/role/aid; returns rect + center.
  `--label` only matches safe UI labels, never content.
- `pick-window [--seconds N] [--title REGEX]` — **click-to-pick**: the user
  clicks any window; returns `{hwnd, title, class, pid, rect}`. No hard-coded
  handles needed.

### Vault / text
- `read-file PATH [--slot NAME] [--encoding ENC] [--reader auto|text|docx|xlsx|pptx|pdf|ocr]
  [--ttl MINUTES] [--label TEXT]` — read file -> slot, metadata only.
  Pluggable readers: text files; Office `docx`/`xlsx`/`pptx` (pure Python);
  `pdf` (needs `pypdf`, installed); `ocr` images via `pytesseract` (needs the
  Tesseract binary, e.g. `winget install UB-Mannheim.TesseractOCR` or set
  `TESSERACT_CMD`). `auto` picks by file extension; OCR/PDF failures return
  `ok:false` with `ocr_unavailable` / `reader_unavailable`.
- `read-window HWND [--aid ID] [--type T] [--index N] [--source auto|value|text]
  [--slot NAME] [--ttl MIN] [--label TEXT]` — read control text via UIA
  (browsers, Office, terminals, editors) -> slot, metadata only.
- `read-explorer HWND [--slot NAME] [--max N] [--ttl MIN] [--label TEXT]` —
  read item names of an Explorer/list window into the vault (metadata only).
- `stats SLOT` — numeric stats: chars, lines, newlines, email tokens, delimiters.
- `lines SLOT [--start I] [--limit N] [--nonempty]` — per-line index/length/email count.
- `slice SLOT (--line N | --lines A:B | --chars A:B) [--slot OUT] [--ttl MIN] [--label TEXT]`
  — make a sub-slot.
- `slots` — list slots (label, age, TTL, chars, lines, hash).
  `slot-info SLOT` — metadata.
- `prune` — delete expired / previous-boot slots.
- `mask SLOT [--line N] [--start I] [--chars N] [--mode gibberish|shape|stars|summary]`:
  - `gibberish` (default): random letters/digits, same length, punctuation kept;
  - `shape`: all letters -> `x`/`X`, digits -> `0`;
  - `stars`: every non-newline char -> `*`;
  - `summary`: per-line `line N: len=… emails=… nonempty=…` (no text).
- `compare A B [--norm newline|strip|trimlines|raw]` — compare slots or
  `@clip` / `@file:PATH`; reports `match`, hashes, first diff index.
- `diff A B [--max-lines N]` — **blind diff**: identical flag, changed/added/
  removed line indexes (0-based, capped), char delta, email delta. No text.
- `duplicates SLOT [--limit N]` — duplicate emails (counts, max copies, group
  sizes only, no addresses) and duplicate lines (line index groups + counts).
- `check-emails SLOT` — address sanity report: email-like tokens, valid-looking,
  unique, duplicate occurrences, malformed count/length histogram, lines with/
  without emails, max per line. No addresses printed.

### Vault expiry / session
- Every slot stores `created`, current `boot` id, optional `expires` (from
  `--ttl` minutes) and `label`. Expired slots and slots from a previous Windows
  boot are auto-deleted on load (error `slot_expired` /
  `slot_expired_reboot`). `slots` shows label, age, TTL, and time left.

### Snapshots & undo
- `snapshot SLOT [--name NAME] [--label TEXT]` — encrypted copy in `snapshots\`.
- `snapshots` — list snapshots (name, source, age, chars, lines, hash).
- `restore NAME --to-slot SLOT [--ttl] [--label]` — hash-verified restore to slot.
- `restore NAME --to-file PATH` — writes file, reads back, `verified`; if the
  file existed, the old file is auto-snapshotted first (`pre_snapshot`).
- `restore NAME --to-window HWND [--x X --y Y] [--verify-aid/--verify-type]
  [--guard G] [--leave-clipboard]` — blind paste restore with readback verify.
- Snapshots are DPAPI-encrypted; `panic` clears them.

### Clipboard
- `clip-write SLOT [--line N] [--transform raw|lf|crlf|strip|trimlines] [--approval ID|--approve MSG]`
  — put slot on clipboard, read back, report `verified`.
- `clip-read [--slot NAME] [--ttl MIN] [--label TEXT]` — capture clipboard -> slot.
- `clip-verify SLOT` — compare current clipboard to slot.
- `clip-save [--slot NAME] [--ttl] [--label]` — remember clipboard text in vault.
- `clip-restore SLOT` — put a saved clipboard slot back (verified).
- `clip-clear` — empty clipboard.
- **`paste` now saves the previous clipboard text and restores it after the
  paste** (`clipboard_restored: true`); pass `--leave-clipboard` to keep the
  pasted content on the clipboard instead.

### Input (blind, with guard + approval + verification)
- `paste HWND SLOT [--line N] [--x X --y Y] [--transform ...]
  [--verify-aid ID --verify-type T --verify-index N] [--verify-norm strip]
  [--guard NAME] [--leave-clipboard] [--approval ID | --approve "MSG"]`
  — guard check, optional approval, save clipboard, focus, optional click,
  ONE Ctrl+V, optional readback hash match, restore clipboard.
- `key HWND CHORD [CHORD...] [--guard NAME] [--approval ID | --approve "MSG"]`
- `type HWND (--slot S | --literal TEXT) [--guard NAME] [--approval ...]`
- `click HWND X Y [--guard NAME] [--approval ...]`
- `triple HWND X Y [--gap MS] [--guard NAME] [--approval ...]`
- `focus HWND`

### Window guard (stops if the target changed)
- `guard-set NAME HWND [--at X,Y] [--expect-title REGEX]` — snapshot window
  (hwnd, pid, class, title, rect) and optionally the sanitized element under
  X,Y (must belong to that window's process). Focus/raise the window before
  guarding a point.
- `guard-check NAME [--at X,Y]` — reports `match` + `problems`
  (`window_gone`, `title_changed`, `rect_changed`, `guard_element_changed`,
  `target_point_not_guarded_element`, `point_not_on_target_window`, …).
- `guard-list`, `guard-clear NAME|*`.
- `--guard NAME` on paste/key/type/click/triple runs the guard first; clicks
  also verify the target point is inside the guarded element.

### User picker & safe preview
- `show SLOT [--line N] [--start I] [--chars N]` — opens a read-only popup
  titled `BLIND preview - SLOT` displaying the content **to the user only**;
  prints only `{shown:true, chars_shown}`.
- `pick SLOT [--slot OUT] [--ttl] [--label]` — opens `BLIND picker - SLOT`.
  The user drags/selects text (or double-clicks a line) and clicks
  **Use selection**. Only the selected range metadata comes back; the tool
  saves the selection into slot OUT and reports chars/lines/emails/hash.
  Cancelling returns `{ok:false, error:"picker_cancelled"}`.
- `show`/`pick` windows are closed by `panic`.

### Approval gate (only the user can approve)
- `request-approval "MESSAGE" [--timeout S]` — opens a topmost modal dialog
  (`APPROVAL REQUIRED - blind tool`) with **Approve** / **Deny** (Deny is
  default; Esc/close/timeout denies). The default timeout is 600 seconds
  (10 minutes), so unattended work can wait for a click. Returns
  `{approved, request_id}`. Only an Approve click writes a one-time approval
  record.
- Destructive commands accept `--approval ID` (one-time, expires after 5 min,
  consumed on use) or `--approve "MESSAGE"` (shows the dialog inline and
  proceeds only if the user clicks Approve). Available on `paste`, `key`,
  `type`, `click`, `triple`, `clip-write`, `restore`.
- Errors: `not_approved`, `approval_missing`, `approval_invalid`,
  `approval_expired`.

### Watch mode (hash-change events only)
- `watch-file PATH [--interval S] [--for SECONDS] [--max-events N]`
- `watch-window HWND [--aid ID] [--type T] [--index N] [--source auto|value|text]
  [--interval S] [--for SECONDS] [--max-events N]`
  Prints JSON-line events: `baseline`, then `change` with `prev_sha256`,
  `sha256`, `chars`, `lines`, `delta_chars`, `elapsed_s`; ends with `watch_end`.
  `--for 0` (default) runs until Ctrl+C.

### Step runner / recipe
- `recipe FILE [--timeout S]` — JSON `{"steps":[{"cmd":"slice","args":[...]}, ...],
  "stop_on_error":true}` (or a plain list; a step may also be an `argv` list or
  a dict with `argv`). Placeholders `{0.slot}`, `{1.sha256}`, … are replaced
  from earlier step results. Steps run as fresh blind.py processes; stops at
  first failure; returns `steps_run`, `steps_total`, `failed_step`, and a
  metadata-only summary per step (`recipe`/`run-recipe`/`panic` are refused as
  steps).

### Audit log
- `audit [--tail N]` — show last N records from `audit.log` (time, command,
  `ok`, slot, chars, lines, hashes, match/verified, guard, errors…). Content is
  never logged.

### Panic
- `panic [--close-titles REGEX]` — clears vault slots, snapshots, guards and
  pending approvals; empties the clipboard; closes blind scratch windows
  (`BLIND…`, `APPROVAL REQUIRED…`). Returns counts. `panic.cmd` is a one-click
  wrapper.

### GUI / hotkeys
- `dashboard` — launches `blind_gui.py`: fields for slot / other slot / file
  path / hwnd / x,y and buttons: Read File, Read Window, Read Explorer, Show
  preview, Pick line, Compare, Copy to clip, Paste, Verify clip, Mask, Slots,
  PANIC. Only metadata JSON is shown in its log; preview/pick windows open for
  the user's eyes only.
- `hotkeys [--duration S]` — starts `blind_hotkeys.py` (without `--duration`
  it runs in the background and returns its pid). Global hotkeys:
  - `Ctrl+Alt+B` — capture clipboard text into slot `hk_clip_HHMMSS` (TTL 15m)
  - `Ctrl+Alt+V` — blind-paste the last slot into the focused window
    (clipboard restored)
  - `Ctrl+Alt+P` — panic
  Events are logged to `hotkeys.log` and printed as JSON metadata.

## Layout map examples
```
# Where is everything in a browser/webmail window (no values, no recipient names, no body)?
blind.cmd map 0xWINDOW --type Button,Hyperlink,ComboBox,Edit,Text --show 120
blind.cmd locate 0xWINDOW --label "^Compose$"
blind.cmd locate 0xWINDOW --label "edit info"
blind.cmd locate 0xWINDOW --label "Add Bcc recipients"
blind.cmd locate 0xWINDOW --role combobox --label "BCC"
blind.cmd locate 0xWINDOW --role textbox           # subject + body rects, value_length only
blind.cmd locate 0xWINDOW --label "^Send"
```

## MCP server (`blindtool-core`)

`blind_mcp.py` is a stdio MCP server that wraps `blind.py`. It returns the same
metadata-only JSON replies: counts, lengths, hashes and flags. Raw private text
is never returned.

Register it in an MCP client config (for example `~/.agents/mcp.json`):

```json
{
  "mcpServers": {
    "blindtool-core": {
      "command": "python",
      "args": ["C:\\path\\to\\blindtool\\blind_mcp.py"]
    }
  }
}
```

It needs only the Python standard library and starts `blind.py` with the same
Python interpreter. The client must approve the server before it starts.

Tools (18): `windows`, `read_file`, `read_window`, `stats`, `compare`, `slots`,
`prune`, `snapshot`, `snapshots`, `clip_read`, `clip_verify`, `clip_restore`,
`guard_set`, `guard_check`, `guard_clear`, `paste`, `restore`, `audit`.

`paste` and `restore` open the Blindtool approval dialog. They wait up to
`timeout` seconds (default 600) for the user click. A timeout returns
`approved: false` with error `denied_or_timeout`.

## Rules for the assistant

1. Never read `vault\*.bin`, `snapshots\*`, or raw source files with file tools;
   only go through `blind.cmd`. Never open restricted content in another app.
2. Never print or ask for raw text. Report metadata, hashes, counts and
   pass/fail only.
3. Need the user to choose? Use `show`/`pick`/`pick-window` — the content or
   click stays with the user; only indexes/metadata come back.
4. Before pasting, compare hashes; after pasting, require `verified: true` or
   `match: true` (use the right `--norm`, e.g. `strip` when the editor adds a
   trailing newline).
5. Always pass `--guard NAME` for clicks/keys/pastes when a guard exists.
6. For destructive actions use `request-approval` / `--approval ID`; never try
   to click the approval dialog yourself or forge approval files.
7. If a command returns `ok: false`, stop and report the error string only.

## Typical flows

Verify a window matches its file:
```
blind.cmd read-file C:\Work\contacts.txt --slot f
blind.cmd read-window 0xWINDOW --type Document --slot w
blind.cmd compare f w --norm newline     -> match: true
```

Blind copy one line safely (user picks if unsure):
```
blind.cmd lines f --nonempty --limit 5        # or:
blind.cmd pick f --slot line4                 # user selects on screen
blind.cmd clip-write line4                    # verified: true
blind.cmd clip-verify line4                   # match: true
```

Paste with guard, readback verify, clipboard restore:
```
blind.cmd guard-set editor 0xWINDOW --at 120,150 --expect-title "Editor"
blind.cmd paste 0xWINDOW line4 --x 120 --y 150 --guard editor --verify-aid :1ic --verify-type Edit --verify-norm strip
```
(exit shows `verified: true`, `clipboard_restored: true` when the old clipboard had text)

Undo / snapshot:
```
blind.cmd snapshot f --name before_edit
blind.cmd restore before_edit --to-slot f        -> verified: true
blind.cmd restore before_edit --to-file C:\Work\notes.txt
```

Recipe example (`recipe.json`):
```json
{"steps": [
  {"cmd": "read-file", "args": ["C:\\Work\\list.txt", "--slot": "f", "--ttl": 60]},
  {"cmd": "slice", "args": ["{0.slot}", "--line", "4", "--slot", "line4"]},
  {"cmd": "compare", "args": ["{1.slot}", "@file:C:\\Work\\list.txt", "--norm", "newline"]}
]}
```

## Notes

- Canonical hash = SHA-256 of UTF-8 text with newlines normalized to `\n`.
  UIA and Notepad/Notepads may use `\r` or `\r\n` internally, so compares use
  normalization by default.
- `paste` briefly owns the clipboard then restores the previous text; if the
  clipboard originally held non-text data, that data cannot be restored
  (`clipboard_restored: false`). `--leave-clipboard` skips restore.
- Slot names: letters, digits, `_`, `.`, `-` (max 64).
- `show` displays whole slot by default; `--chars N` limits display.
- Tested: vault/DPAPI, file/window reads, clipboard save/restore, paste +
  restore, guard set/check/fail, approval timeout/deny/consume/expire, view
  show/pick/cancel, dashboard launch, hotkey registration + Ctrl+Alt+B capture,
  pick-window timeout + click, snapshot/restore slot/file/window, watch-file,
  diff, duplicates, check-emails, mask modes, recipe, audit, docx/xlsx/pptx
  readers, OCR/PDF unavailability messages.

## Limits

- **Windows only.** DPAPI, UI Automation and the input helpers are Win32 APIs.
- The vault protects data at rest with the current Windows user's DPAPI key.
  Blindtool is a privacy boundary between the assistant and its stdout, not a
  malware sandbox: anything running as your Windows user can call the tool.
- Some apps expose little through UI Automation (games, canvas apps, remote
  desktops). Use `show`/`pick` when the assistant should not read the content
  at all.
- Guard checks on a specific point require the target window to be focused and
  uncovered when `guard-set --at` is created.
- `ocr` needs the Tesseract binary; `pdf` needs `pypdf`. Office readers use the
  Python standard library.
- Blindtool does not send email, run bulk operations, or bypass the approval
  dialog. Only a real Approve click creates a one-time approval.

## License

MIT — see [LICENSE](LICENSE).
