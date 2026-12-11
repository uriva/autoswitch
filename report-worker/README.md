# Report Intake Worker (`report-worker/`)

Cloudflare Worker + D1 private intake service for explicit hotkey issue reports sent by [`retype`](https://github.com/uriva/retype) (`POST https://reports.retype.uriv.me/v1/report`).

The Worker source code lives in this repository for transparency and auditability, while the deployed Cloudflare Worker, D1 database, and API secrets are operated privately by the maintainer. **User-submitted reports stay strictly private inside Cloudflare D1 (`retype-reports`) and are never posted to public GitHub issues or anywhere else publicly.**

## How Reports Are Screened & Stored

1. **Strict schema & size bounds (`POST /v1/report`):** Accepts only `application/json` payloads `<= 4096` bytes with `sentence` (`<= 500` chars), `layout`, `app_version`, `os`, optional `recent_decisions_summary` (`<= 600` chars), and `pii_verified_local: true`.
2. **Privacy-preserving rate limits:** Enforces hourly and daily per-IP limits using a salted daily SHA-256 IP hash. Raw IP addresses are never stored.
3. **Deduplication:** Canonicalizes `(layout, sentence)` into a SHA-256 `sentence_hash`. Duplicate reports increment `report_count` in D1 and return `200` (`{ ok: true, status: "duplicate", report_id, report_count }`) without re-calling the screening model.
4. **Defense-in-depth PII verification:** Runs a deterministic server-side PII/secret check across both `sentence` and `recent_decisions_summary`. Rejected reports are redacted to `[REDACTED_PII]` before persisting (`status = 'rejected_pii'`, HTTP `422`).
5. **`@uriv/chaff` prompt-injection & quality screening:** Calls `callDecisionModel` (`gemini-decision-1`, with optional `jev` / `respan` provider config) using conservative fail-closed thresholds (`prompt_injection < 0.25`, `contains_pii_or_secrets < 0.30`, `genuine_typing_report >= 0.65`, and a safe typing-bug category covering English/Hebrew typos, layout switches, and false positives). Provider errors fail closed (`screening_failed`).
6. **Strictly private D1 storage (`pending_fix`):** Verified reports are stored privately in Cloudflare D1 with `status = 'pending_fix'` and return HTTP `201` (`{ ok: true, status: "accepted", report_id }`). The worker contains no GitHub API code or tokens and can never publish user reports to GitHub.

## Private Cloudflare Deployment (`reports.retype.uriv.me`)

Run from `report-worker/`:

```bash
npm ci
npx wrangler d1 create retype-reports
# Paste the returned D1 UUID into a temporary deploy config (never commit real IDs into wrangler.jsonc)
npm run db:migrate:remote
npx wrangler secret put GEMINI_API_KEY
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
