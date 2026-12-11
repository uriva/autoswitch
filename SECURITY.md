# Security & Privacy

`retype` runs as a local background keyboard utility, so you should be able to verify exactly what it sees, what it stores, and what it never sends anywhere.

## 1. Zero Network Calls in the Daemon

- **100% offline inference:** The daemon (`retype/daemon.py`), language detector (`retype/detector.py`), and pure-NumPy neural models (`retype/typo_model.py`, `retype/context_lm.py`, `models/*.npz`) make **zero** HTTP, TCP, or UDP network calls.
- **No telemetry, no analytics, no cloud fallback:** Nothing you type ever leaves your machine.
- **Local-only IPC:** On Unix systems, the daemon binds a local `AF_UNIX` control socket with owner-only `0o600` permissions (`retype/daemon.py`) strictly for local CLI commands (`retype status`, `retype toggle`, `retype pause`, `retype resume`).
- **Explicit updates only:** The only command that touches the network is `retype update` (`retype/cli.py`), which runs `git pull --ff-only` when you explicitly invoke it.

## 2. Purely In-Memory Ring Buffer (Nothing Written to Disk by Default)

- While running, `retype` keeps a short, rolling **in-memory** buffer (`FlightRecorder` in `retype/reports.py`: capped at 480 raw key events / 80 decisions / 60 seconds) strictly in RAM.
- **Nothing is written to disk** during normal typing.
- The only time recent events are saved to disk is when **you explicitly trigger an issue capture** (Double-tap Right Ctrl, or `retype report`), which appends a local snapshot to `~/.config/retype/reports.jsonl` for your own inspection. It is never uploaded automatically.

## 3. Honest Password-Field Behavior by OS

Because `retype` operates at the OS keyboard layer, password-field visibility depends on what each OS exposes:

- **macOS (`CoreGraphics` `CGEventTap` + Carbon `TIS`):** Requires Accessibility permission for the terminal/app running `retype`. macOS automatically enables **Secure Event Input** in system password fields and password managers, which blocks `CGEventTap` from seeing keystrokes inside those fields.
- **Linux (`evdev` + `uinput` pass-through):** Runs unprivileged via a `70-retype.rules` udev rule (no root daemon). Because `evdev` reads physical keyboard events below the display server, Linux does not signal when a password field is focused. `retype` leaves random strings, mixed digits/symbols, and code untouched, and you can pause instantly anytime with **Double-tap Right Shift** (or the tray icon).
- **Windows (Win32 `WH_KEYBOARD_LL` + `SendInput`):** Runs with standard user privileges (no admin required). Windows UIPI blocks low-level hooks from observing elevated/UAC windows, though standard non-elevated password fields are visible to the hook. You can pause anytime with **Double-tap Right Shift** or the system tray icon.

## 4. Test Completely Offline Before Granting Permissions

You can test the local models before starting the daemon or granting any OS keyboard permissions:

```bash
retype test "definately wroks teh akuo ,usv/"
```

`retype test` runs the exact same local `CharGRU-LM`, `TypoMLP`, and `wordfreq` detector on the words you pass on the command line, with zero keyboard hooks active.

## 5. Open Source & Auditable

- **MIT licensed** pure Python + NumPy — no obfuscated binaries or closed-source helpers.
- The pre-trained weights in `models/*.npz` (~2.7 MB total) are standard NumPy arrays that can be inspected or retrained from scratch with `python3 -m retype.train_model`.
- To report a security issue, open an issue on [GitHub](https://github.com/uriva/retype/issues) or contact the maintainer directly.
