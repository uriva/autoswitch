# autoswitch — Agent Guidelines

## Local Issue Report Triage Workflow

When the user says they captured/added autoswitch reports (triggered via double-tap Right Ctrl, stored in `~/.config/autoswitch/reports.jsonl`):

1. **Inspect reports:**
   - Run `autoswitch reports` and `autoswitch reports show <id>` (or read `~/.config/autoswitch/reports.jsonl`) to inspect the captured raw keystroke timeline, decisions (`keep`, `switch`, `mid_word_switch`, `typo_fix`, etc.), and `CharGRU-LM` / `wordfreq` scores.
2. **Fix safely (zero false positives):**
   - Distinguish clean, high-confidence fixes from ambiguous/multi-edit typos that should intentionally stay untouched to avoid false corrections.
   - Add both positive regression tests and negative safety tests in `tests/` (replaying captured sequences when helpful).
3. **Verify:**
   - Run the full test suite:
     ```bash
     .runtime-venv/bin/python -m unittest discover -s tests -v
     ```
4. **Apply & clean up:**
   - Restart the running user daemon so changes take effect immediately:
     ```bash
     autoswitch restart
     ```
   - Clear **only** the processed reports using the highest ID you actually inspected so any newer reports captured while fixing are preserved:
     ```bash
     autoswitch reports clear --up-to <max_inspected_id>
     ```
   - Commit and push changes to `origin/main` when appropriate.

## CI & Deployment

- **Landing page auto-deploy:** Pushing changes to `site/**` or `wrangler.jsonc` on `main` automatically deploys `autoswitch.uriv.me` via `.github/workflows/deploy.yml` (`Deploy Site`). Do not run `wrangler deploy` manually or ask the user whether to deploy.
- **Cross-platform CI:** `.github/workflows/ci.yml` runs unit tests on **Linux, macOS, and Windows** on every push to `main` and PR. After pushing, check `gh run list` / `gh run watch` to verify CI is green across all platforms (watch out for OS-specific test assumptions like `/usr/bin/*` paths or `shutil.which` + `sys.platform` mocking on Windows).
