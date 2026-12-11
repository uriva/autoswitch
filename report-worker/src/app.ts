import { verifyReportPii } from "./pii.ts";
import {
  screenReportWithChaff,
  type ChaffScreeningConfig,
} from "./screening.ts";
import type {
  LatestReleaseInfo,
  ReportRecord,
  ReportStatus,
  ReportStore,
  ScreeningResult,
  ValidatedReportPayload,
} from "./types.ts";
import {
  readBoundedJsonBody,
  sha256Hex,
  validateReportPayload,
  ValidationError,
} from "./validation.ts";
import { buildReleaseInfo, isVersionOutdated } from "./version.ts";

export interface AppConfig {
  rateLimitSalt: string;
  maxReportsPerHourPerIp: number;
  maxReportsPerDayPerIp: number;
  minAppVersion?: string;
  chaff: ChaffScreeningConfig;
}

export interface AppDeps {
  store: ReportStore;
  config: AppConfig;
  now?: () => Date;
  generateId?: () => string;
  getLatestRelease?: () => Promise<LatestReleaseInfo | null>;
  screenReport?: (
    payload: ValidatedReportPayload,
    config: ChaffScreeningConfig,
  ) => Promise<ScreeningResult>;
}

const REDACTED_PII_SENTINEL = "[REDACTED_PII]";

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...(extraHeaders ?? {}),
    },
  });
}

function extractCallerIp(request: Request): string {
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  if (xff) return xff;
  return "unknown";
}

async function computeSaltedIpHash(
  ip: string,
  salt: string,
  dayKey: string,
): Promise<string> {
  return sha256Hex(`${salt}\u0000${dayKey}\u0000${ip}`);
}

function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /unique constraint/i.test(msg);
}

async function insertOrHandleConcurrentDuplicate(
  store: ReportStore,
  record: ReportRecord,
  nowIso: string,
): Promise<Response | null> {
  try {
    await store.insertReport(record);
    return null;
  } catch (err) {
    if (!isUniqueConstraintError(err)) {
      throw err;
    }
    const existing = await store.findByHash(record.sentence_hash);
    if (!existing) {
      throw err;
    }
    const updated = await store.incrementDuplicate(record.sentence_hash, nowIso);
    return jsonResponse(
      {
        ok: true,
        status: "duplicate",
        report_id: updated.id,
        report_count: updated.report_count,
      },
      200,
    );
  }
}

export async function handleRequest(
  request: Request,
  deps: AppDeps,
): Promise<Response> {
  const url = new URL(request.url);

  if (url.pathname === "/health" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "retype-report-intake" }, 200);
  }

  if (url.pathname !== "/v1/report") {
    return jsonResponse({ ok: false, error: "not_found" }, 404);
  }

  if (request.method !== "POST") {
    return jsonResponse(
      { ok: false, error: "method_not_allowed" },
      405,
      { Allow: "POST" },
    );
  }

  const nowDate = deps.now ? deps.now() : new Date();
  const nowIso = nowDate.toISOString();
  const nowEpoch = Math.floor(nowDate.getTime() / 1000);
  const dayKey = nowIso.slice(0, 10);

  // 1. Rate limiting by salted daily IP hash (raw IP is NEVER persisted)
  const ipHash = await computeSaltedIpHash(
    extractCallerIp(request),
    deps.config.rateLimitSalt,
    dayKey,
  );

  const hourlyLimit = await deps.store.consumeRateLimit(
    `h:${ipHash}`,
    deps.config.maxReportsPerHourPerIp,
    3600,
    nowEpoch,
  );
  if (!hourlyLimit.allowed) {
    return jsonResponse(
      {
        ok: false,
        error: "rate_limited",
        retry_after_seconds: hourlyLimit.retryAfterSeconds,
      },
      429,
      { "Retry-After": String(hourlyLimit.retryAfterSeconds) },
    );
  }

  const dailyLimit = await deps.store.consumeRateLimit(
    `d:${ipHash}`,
    deps.config.maxReportsPerDayPerIp,
    86400,
    nowEpoch,
  );
  if (!dailyLimit.allowed) {
    return jsonResponse(
      {
        ok: false,
        error: "rate_limited",
        retry_after_seconds: dailyLimit.retryAfterSeconds,
      },
      429,
      { "Retry-After": String(dailyLimit.retryAfterSeconds) },
    );
  }

  // 2. Bounded JSON parsing + strict payload schema validation
  let payload: ValidatedReportPayload;
  try {
    const raw = await readBoundedJsonBody(request);
    payload = await validateReportPayload(raw);
  } catch (err) {
    if (err instanceof ValidationError) {
      return jsonResponse(
        { ok: false, error: err.code, message: err.message },
        err.status,
      );
    }
    return jsonResponse(
      { ok: false, error: "invalid_payload", message: "Invalid request payload" },
      400,
    );
  }

  // 2b. Reject outdated app versions BEFORE dedup, AI screening, or D1 storage
  // so users are prompted to update first (zero background checks during normal typing).
  let latestRelease: LatestReleaseInfo | null = null;
  if (deps.getLatestRelease) {
    try {
      latestRelease = await deps.getLatestRelease();
    } catch {
      latestRelease = null;
    }
  } else if (deps.config.minAppVersion) {
    latestRelease = buildReleaseInfo(deps.config.minAppVersion);
  }
  if (latestRelease && isVersionOutdated(payload.app_version, latestRelease.version)) {
    return jsonResponse(
      {
        ok: false,
        status: "outdated_version",
        error: "outdated_version",
        current_version: payload.app_version,
        latest_version: latestRelease.version,
        download_url: latestRelease.download_url,
        release_url: latestRelease.release_url,
        message: `Please update retype to ${latestRelease.version} before reporting — this issue may already be fixed.`,
      },
      426,
    );
  }

  // 3. Deduplication by sentence_hash (prevents repeat LLM calls & duplicate rows)
  const existing = await deps.store.findByHash(payload.sentence_hash);
  if (existing) {
    const updated = await deps.store.incrementDuplicate(
      payload.sentence_hash,
      nowIso,
    );
    return jsonResponse(
      {
        ok: true,
        status: "duplicate",
        report_id: updated.id,
        report_count: updated.report_count,
      },
      200,
    );
  }

  const reportId = deps.generateId ? deps.generateId() : crypto.randomUUID();

  // 4. Server-side defense-in-depth deterministic PII verification
  const piiResult = verifyReportPii(
    payload.sentence,
    payload.recent_decisions_summary,
  );

  if (!piiResult.ok) {
    // Never retain raw PII even in the private database.
    const rejectedRecord: ReportRecord = {
      id: reportId,
      created_at: nowIso,
      last_seen_at: nowIso,
      report_count: 1,
      sentence_hash: payload.sentence_hash,
      sentence: REDACTED_PII_SENTINEL,
      layout: payload.layout,
      os: payload.os,
      app_version: payload.app_version,
      recent_decisions_summary: null,
      pii_verified_local: true,
      pii_ok: false,
      pii_reasons: piiResult.reasons,
      injection_verdict: "skipped_pii",
      injection_reason: `Blocked by deterministic PII check: ${piiResult.reasons.join(", ")}`,
      screening_meta: null,
      github_issue_number: null,
      github_issue_url: null,
      status: "rejected_pii",
    };
    const dupResp = await insertOrHandleConcurrentDuplicate(deps.store, rejectedRecord, nowIso);
    if (dupResp) return dupResp;
    return jsonResponse(
      {
        ok: false,
        status: "rejected_pii",
        report_id: reportId,
        reasons: piiResult.reasons,
      },
      422,
    );
  }

  // 5. @uriv/chaff decision model screening (prompt injection + subtle PII + quality)
  const screener = deps.screenReport ?? screenReportWithChaff;
  const screening = await screener(payload, deps.config.chaff);

  if (!screening.accepted || !screening.category) {
    const isLlmPii = screening.verdict === "pii_detected";
    const status: ReportStatus = isLlmPii
      ? "rejected_pii_llm"
      : screening.verdict === "prompt_injection"
      ? "rejected_injection"
      : screening.verdict === "error"
      ? "screening_failed"
      : "rejected_spam";

    const blockedRecord: ReportRecord = {
      id: reportId,
      created_at: nowIso,
      last_seen_at: nowIso,
      report_count: 1,
      sentence_hash: payload.sentence_hash,
      sentence: isLlmPii ? REDACTED_PII_SENTINEL : payload.sentence,
      layout: payload.layout,
      os: payload.os,
      app_version: payload.app_version,
      recent_decisions_summary: isLlmPii ? null : payload.recent_decisions_summary,
      pii_verified_local: true,
      pii_ok: !isLlmPii,
      pii_reasons: isLlmPii ? ["llm_detected_pii"] : [],
      injection_verdict: screening.verdict,
      injection_reason: screening.reason,
      screening_meta: screening.scores ?? null,
      github_issue_number: null,
      github_issue_url: null,
      status,
    };
    const dupResp = await insertOrHandleConcurrentDuplicate(deps.store, blockedRecord, nowIso);
    if (dupResp) return dupResp;

    if (isLlmPii) {
      return jsonResponse(
        {
          ok: false,
          status: "rejected_pii",
          report_id: reportId,
          reasons: ["possible_personal_info"],
        },
        422,
      );
    }

    // Return neutral 202 so attackers get no oracle signal for tuning prompt injections.
    return jsonResponse(
      {
        ok: true,
        status: "held_for_review",
        report_id: reportId,
      },
      202,
    );
  }

  // 6. Store verified safe report privately in D1 for autonomous triage (never posted to GitHub)
  const acceptedRecord: ReportRecord = {
    id: reportId,
    created_at: nowIso,
    last_seen_at: nowIso,
    report_count: 1,
    sentence_hash: payload.sentence_hash,
    sentence: payload.sentence,
    layout: payload.layout,
    os: payload.os,
    app_version: payload.app_version,
    recent_decisions_summary: payload.recent_decisions_summary,
    pii_verified_local: true,
    pii_ok: true,
    pii_reasons: [],
    injection_verdict: "safe",
    injection_reason: screening.reason,
    screening_meta: screening.scores ?? null,
    github_issue_number: null,
    github_issue_url: null,
    status: "pending_fix",
  };
  const dupResp = await insertOrHandleConcurrentDuplicate(deps.store, acceptedRecord, nowIso);
  if (dupResp) return dupResp;

  return jsonResponse(
    {
      ok: true,
      status: "accepted",
      report_id: reportId,
    },
    201,
  );
}
