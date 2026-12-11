import type {
  InjectionVerdict,
  NormalizedOS,
  RateLimitResult,
  ReportRecord,
  ReportStatus,
  ReportStore,
  ScreeningScores,
} from "./types.ts";

interface D1ReportRow {
  id: string;
  created_at: string;
  last_seen_at: string;
  report_count: number;
  sentence_hash: string;
  sentence: string;
  layout: string;
  os: string;
  app_version: string;
  recent_decisions_summary: string | null;
  pii_verified_local: number;
  pii_ok: number;
  pii_reasons: string | null;
  injection_verdict: string;
  injection_reason: string | null;
  screening_meta: string | null;
  github_issue_number: number | null;
  github_issue_url: string | null;
  status: string;
}

function rowToRecord(row: D1ReportRow): ReportRecord {
  return {
    id: row.id,
    created_at: row.created_at,
    last_seen_at: row.last_seen_at,
    report_count: row.report_count,
    sentence_hash: row.sentence_hash,
    sentence: row.sentence,
    layout: row.layout,
    os: row.os as NormalizedOS,
    app_version: row.app_version,
    recent_decisions_summary: row.recent_decisions_summary,
    pii_verified_local: row.pii_verified_local === 1,
    pii_ok: row.pii_ok === 1,
    pii_reasons: row.pii_reasons ? (JSON.parse(row.pii_reasons) as string[]) : [],
    injection_verdict: row.injection_verdict as InjectionVerdict,
    injection_reason: row.injection_reason,
    screening_meta: row.screening_meta
      ? (JSON.parse(row.screening_meta) as ScreeningScores)
      : null,
    github_issue_number: row.github_issue_number,
    github_issue_url: row.github_issue_url,
    status: row.status as ReportStatus,
  };
}

export class D1ReportStore implements ReportStore {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async findByHash(sentenceHash: string): Promise<ReportRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM reports WHERE sentence_hash = ? LIMIT 1")
      .bind(sentenceHash)
      .first<D1ReportRow>();
    return row ? rowToRecord(row) : null;
  }

  async incrementDuplicate(sentenceHash: string, nowIso: string): Promise<ReportRecord> {
    await this.db
      .prepare(
        "UPDATE reports SET report_count = report_count + 1, last_seen_at = ? WHERE sentence_hash = ?",
      )
      .bind(nowIso, sentenceHash)
      .run();
    const updated = await this.findByHash(sentenceHash);
    if (!updated) {
      throw new Error(`Expected existing report for hash ${sentenceHash}`);
    }
    return updated;
  }

  async insertReport(record: ReportRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO reports (
          id, created_at, last_seen_at, report_count, sentence_hash, sentence,
          layout, os, app_version, recent_decisions_summary, pii_verified_local,
          pii_ok, pii_reasons, injection_verdict, injection_reason, screening_meta,
          github_issue_number, github_issue_url, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.id,
        record.created_at,
        record.last_seen_at,
        record.report_count,
        record.sentence_hash,
        record.sentence,
        record.layout,
        record.os,
        record.app_version,
        record.recent_decisions_summary,
        record.pii_verified_local ? 1 : 0,
        record.pii_ok ? 1 : 0,
        record.pii_reasons.length > 0 ? JSON.stringify(record.pii_reasons) : null,
        record.injection_verdict,
        record.injection_reason,
        record.screening_meta ? JSON.stringify(record.screening_meta) : null,
        record.github_issue_number,
        record.github_issue_url,
        record.status,
      )
      .run();
  }

  async updateGithubIssue(
    id: string,
    issueNumber: number | null,
    issueUrl: string | null,
    status: ReportStatus,
  ): Promise<void> {
    await this.db
      .prepare(
        "UPDATE reports SET github_issue_number = ?, github_issue_url = ?, status = ? WHERE id = ?",
      )
      .bind(issueNumber, issueUrl, status, id)
      .run();
  }

  async countIssuesCreatedSince(sinceIso: string): Promise<number> {
    const row = await this.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM reports WHERE status = 'issue_created' AND created_at >= ?",
      )
      .bind(sinceIso)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }

  async consumeRateLimit(
    bucketKey: string,
    limit: number,
    windowSeconds: number,
    nowEpochSeconds: number,
  ): Promise<RateLimitResult> {
    const windowStart = Math.floor(nowEpochSeconds / windowSeconds) * windowSeconds;
    const expiresAt = windowStart + windowSeconds;
    const fullKey = `${bucketKey}:${windowStart}`;

    // Best-effort cleanup of expired buckets to keep table tiny.
    await this.db
      .prepare("DELETE FROM rate_limits WHERE expires_at <= ?")
      .bind(nowEpochSeconds)
      .run();

    const row = await this.db
      .prepare(
        `INSERT INTO rate_limits (bucket_key, count, expires_at)
         VALUES (?, 1, ?)
         ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1
         RETURNING count, expires_at`,
      )
      .bind(fullKey, expiresAt)
      .first<{ count: number; expires_at: number }>();

    const currentCount = Number(row?.count ?? 1);
    const retryAfterSeconds = Math.max(1, (row?.expires_at ?? expiresAt) - nowEpochSeconds);

    return {
      allowed: currentCount <= limit,
      retryAfterSeconds,
    };
  }
}

export class MemoryReportStore implements ReportStore {
  private readonly recordsByHash = new Map<string, ReportRecord>();
  private readonly recordsById = new Map<string, ReportRecord>();
  private readonly rateBuckets = new Map<string, { count: number; expiresAt: number }>();

  listAll(): ReportRecord[] {
    return Array.from(this.recordsById.values()).map((r) => ({ ...r }));
  }

  async findByHash(sentenceHash: string): Promise<ReportRecord | null> {
    const found = this.recordsByHash.get(sentenceHash);
    return found ? { ...found } : null;
  }

  async incrementDuplicate(sentenceHash: string, nowIso: string): Promise<ReportRecord> {
    const found = this.recordsByHash.get(sentenceHash);
    if (!found) {
      throw new Error(`Expected existing report for hash ${sentenceHash}`);
    }
    found.report_count += 1;
    found.last_seen_at = nowIso;
    return { ...found };
  }

  async insertReport(record: ReportRecord): Promise<void> {
    if (this.recordsByHash.has(record.sentence_hash)) {
      throw new Error("UNIQUE constraint failed: reports.sentence_hash");
    }
    const copy: ReportRecord = {
      ...record,
      pii_reasons: [...record.pii_reasons],
      screening_meta: record.screening_meta ? { ...record.screening_meta } : null,
    };
    this.recordsByHash.set(copy.sentence_hash, copy);
    this.recordsById.set(copy.id, copy);
  }

  async updateGithubIssue(
    id: string,
    issueNumber: number | null,
    issueUrl: string | null,
    status: ReportStatus,
  ): Promise<void> {
    const found = this.recordsById.get(id);
    if (!found) return;
    found.github_issue_number = issueNumber;
    found.github_issue_url = issueUrl;
    found.status = status;
  }

  async countIssuesCreatedSince(sinceIso: string): Promise<number> {
    let count = 0;
    for (const r of this.recordsById.values()) {
      if (r.status === "issue_created" && r.created_at >= sinceIso) {
        count += 1;
      }
    }
    return count;
  }

  async consumeRateLimit(
    bucketKey: string,
    limit: number,
    windowSeconds: number,
    nowEpochSeconds: number,
  ): Promise<RateLimitResult> {
    for (const [k, v] of this.rateBuckets.entries()) {
      if (v.expiresAt <= nowEpochSeconds) {
        this.rateBuckets.delete(k);
      }
    }
    const windowStart = Math.floor(nowEpochSeconds / windowSeconds) * windowSeconds;
    const expiresAt = windowStart + windowSeconds;
    const fullKey = `${bucketKey}:${windowStart}`;
    const existing = this.rateBuckets.get(fullKey);
    const nextCount = (existing?.count ?? 0) + 1;
    this.rateBuckets.set(fullKey, { count: nextCount, expiresAt });
    return {
      allowed: nextCount <= limit,
      retryAfterSeconds: Math.max(1, expiresAt - nowEpochSeconds),
    };
  }
}
