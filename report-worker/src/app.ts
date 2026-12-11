import { createSafeGithubIssue, type CreatedGithubIssue } from "./github.ts";
import { verifyReportPii } from "./pii.ts";
import {
  screenReportWithChaff,
  type ChaffScreeningConfig,
} from "./screening.ts";
import type {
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

export interface AppConfig {
  githubRepo: string;
  githubToken?: string;
  githubIssueLabel: string;
  rateLimitSalt: string;
  maxReportsPerHourPerIp: number;
  maxReportsPerDayPerIp: number;
  maxDailyGithubIssues: number;
  chaff: ChaffScreeningConfig;
}

export interface AppDeps {
  store: ReportStore;
  config: AppConfig;
  now?: () => Date;
  generateId?: () => string;
  screenReport?: (
    payload: ValidatedReportPayload,
    config: ChaffScreeningConfig,
  ) => Promise<ScreeningResult>;
  createGithubIssue?: (params: {
    repo: string;
    token: string;
    label: string;
    reportId: string;
    category: NonNullable<ScreeningResult["category"]>;
    payload: ValidatedReportPayload;
  }) => Promise<CreatedGithubIssue>;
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
        github_issue_number: updated.github_issue_number,
        github_issue_url: updated.github_issue_url,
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

  // 3. Deduplication by sentence_hash (prevents repeat LLM calls & duplicate GitHub issues)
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
        github_issue_number: updated.github_issue_number,
        github_issue_url: updated.github_issue_url,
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

  if (!screening.allowGithubIssue || !screening.category) {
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

  // 6. Global daily GitHub issue cap (protects uriva/retype from distributed spam)
  const since24hIso = new Date(nowDate.getTime() - 24 * 3600 * 1000).toISOString();
  const dailyCreatedCount = await deps.store.countIssuesCreatedSince(since24hIso);

  const initialRecord: ReportRecord = {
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
    status:
      dailyCreatedCount >= deps.config.maxDailyGithubIssues
        ? "capped_for_review"
        : "github_failed",
  };
  const dupResp = await insertOrHandleConcurrentDuplicate(deps.store, initialRecord, nowIso);
  if (dupResp) return dupResp;

  if (dailyCreatedCount >= deps.config.maxDailyGithubIssues) {
    return jsonResponse(
      {
        ok: true,
        status: "held_for_review",
        report_id: reportId,
      },
      202,
    );
  }

  if (!deps.config.githubToken) {
    return jsonResponse(
      {
        ok: true,
        status: "held_for_review",
        report_id: reportId,
      },
      202,
    );
  }

  // 7. Create safe GitHub issue on uriva/retype
  const issueCreator = deps.createGithubIssue ?? createSafeGithubIssue;
  try {
    const created = await issueCreator({
      repo: deps.config.githubRepo,
      token: deps.config.githubToken,
      label: deps.config.githubIssueLabel,
      reportId,
      category: screening.category,
      payload,
    });
    await deps.store.updateGithubIssue(
      reportId,
      created.number,
      created.url,
      "issue_created",
    );
    return jsonResponse(
      {
        ok: true,
        status: "issue_created",
        report_id: reportId,
        github_issue_number: created.number,
        github_issue_url: created.url,
      },
      201,
    );
  } catch {
    await deps.store.updateGithubIssue(reportId, null, null, "github_failed");
    return jsonResponse(
      {
        ok: true,
        status: "held_for_review",
        report_id: reportId,
      },
      202,
    );
  }
}
