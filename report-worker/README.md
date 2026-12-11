# Report Intake Worker (`report-worker/`)

Cloudflare Worker + D1 intake service for explicit hotkey issue reports sent by [`retype`](https://github.com/uriva/retype) (`POST https://reports.retype.uriv.me/v1/report`).

The Worker source code lives in this repository for transparency and auditability, while the deployed Cloudflare Worker, D1 database, and API secrets are operated privately by the maintainer.

## How Reports Are Screened

1. **Strict schema & size bounds (`POST /v1/report`):** Accepts only `application/json` payloads `<= 4096` bytes with `sentence` (`<= 500` chars), `layout`, `app_version`, `os`, optional `recent_decisions_summary` (`<= 600` chars), and `pii_verified_local: true`.
2. **Privacy-preserving rate limits:** Enforces hourly and daily per-IP limits using a salted daily SHA-256 IP hash. Raw IP addresses are never stored.
3. **Deduplication:** Canonicalizes `(layout, sentence)` into a SHA-256 `sentence_hash`. Duplicate reports increment `report_count` in D1 and return `200` without re-calling the screening model or opening duplicate GitHub issues.
4. **Defense-in-depth PII verification:** Runs a deterministic server-side PII/secret check across both `sentence` and `recent_decisions_summary`. Rejected reports are redacted to `[REDACTED_PII]` before persisting and never leave the private D1 database.
5. **`@uriv/chaff` prompt-injection & quality screening:** Calls `callDecisionModel` (`gemini-decision-1`, with optional `jev` / `respan` provider config) using conservative fail-closed thresholds (`prompt_injection < 0.25`, `contains_pii_or_secrets < 0.30`, `genuine_typing_report >= 0.65`, and a safe typing-bug category). Provider errors fail closed (`screening_failed`) and never open a GitHub issue.
6. **Safe GitHub issue creation:** Only verified, genuine reports open an issue on `uriva/retype` labeled `user-report`, with untrusted-data framing, neutralized `@mentions`, safe backtick fences, a daily global issue cap, and a shell-escaped `retype test '...'` reproduction command.

## Private Cloudflare Deployment (`reports.retype.uriv.me`)

Run from `report-worker/`:

```bash
npm ci
npx wrangler d1 create retype-reports
# Paste the returned D1 UUID into wrangler.jsonc (`database_id`)
npm run db:migrate:remote
npx wrangler secret put GEMINI_API_KEY
npx wrangler secret put GITHUB_TOKEN      # fine-grained PAT scoped to uriva/retype (issues: write)
npx wrangler secret put RATE_LIMIT_SALT   # random 32-byte hex string
npm run deploy
```

## Local Verification

```bash
npm ci
npm run typecheck
npm test
npm run build:check
```
