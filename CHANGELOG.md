# Changelog

## 1.0.0 — 2026-12-28

First public release.

### Included

- Blind file, window and Explorer readers with pluggable text, Office, PDF and
  OCR backends.
- DPAPI-encrypted vault with named slots, labels, TTL expiry and automatic
  cleanup across Windows reboots.
- Metadata-only statistics, comparisons, diffs, duplicate finder and email
  sanity report.
- Clipboard save/restore, verified copy/paste, readback verification and
  automatic clipboard restoration.
- Window guards that stop input if the target window, title, rectangle or
  guarded element changes.
- User-owned preview (`show`) and picker (`pick`) popups; only ranges and
  metadata return to the assistant.
- One-time human approval gate for destructive commands.
- Encrypted snapshots and verified undo to a slot, file or window.
- File and window watch mode with hash-change events only.
- Metadata-only JSON recipe runner.
- Metadata-only audit log and panic button.
- Tk dashboard, global hotkeys and click-to-pick window selector.
- Four irreversible mask modes: gibberish, shape, stars and line summary.
