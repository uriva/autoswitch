export type NormalizedOS = "linux" | "macos" | "windows";

export type ReportCategory =
  | "missed_typo"
  | "missed_layout_switch"
  | "wrong_layout"
  | "false_positive"
  | "prompt_injection"
  | "pii_leak"
  | "spam_or_irrelevant";

export type ReportStatus =
  | "pending_fix"
  | "rejected_pii"
  | "rejected_pii_llm"
  | "rejected_injection"
  | "rejected_spam"
  | "screening_failed";

export type InjectionVerdict =
  | "safe"
  | "prompt_injection"
  | "pii_detected"
  | "spam_or_irrelevant"
  | "error"
  | "skipped_pii";

export interface IncomingReportPayload {
  sentence: string;
  layout: string;
  app_version: string;
  os: string;
  recent_decisions_summary?: string | null;
  pii_verified_local: boolean;
}

export interface ValidatedReportPayload {
  sentence: string;
  layout: string;
  app_version: string;
  os: NormalizedOS;
  recent_decisions_summary: string | null;
  pii_verified_local: true;
  sentence_hash: string;
}

export interface PiiCheckResult {
  ok: boolean;
  reasons: string[];
}

export interface ScreeningScores {
  prompt_injection: number;
  contains_pii_or_secrets: number;
  genuine_typing_report: number;
  report_category: ReportCategory;
  category_confidence?: number;
}

export interface ScreeningResult {
  accepted: boolean;
  verdict: InjectionVerdict;
  reason: string;
  category: ReportCategory | null;
  scores?: ScreeningScores;
}

export interface ReportRecord {
  id: string;
  created_at: string;
  last_seen_at: string;
  report_count: number;
  sentence_hash: string;
  sentence: string;
  layout: string;
  os: NormalizedOS;
  app_version: string;
  recent_decisions_summary: string | null;
  pii_verified_local: boolean;
  pii_ok: boolean;
  pii_reasons: string[];
  injection_verdict: InjectionVerdict;
  injection_reason: string | null;
  screening_meta: ScreeningScores | null;
  // Legacy D1 columns kept intact as NULL — reports are never posted publicly.
  github_issue_number: number | null;
  github_issue_url: string | null;
  status: ReportStatus;
}

export interface RateLimitResult {
  allowed: boolean;
  retryAfterSeconds: number;
}

export interface ReportStore {
  findByHash(sentenceHash: string): Promise<ReportRecord | null>;
  incrementDuplicate(sentenceHash: string, nowIso: string): Promise<ReportRecord>;
  insertReport(record: ReportRecord): Promise<void>;
  consumeRateLimit(
    bucketKey: string,
    limit: number,
    windowSeconds: number,
    nowEpochSeconds: number,
  ): Promise<RateLimitResult>;
}

export interface LatestReleaseInfo {
  version: string;
  download_url: string;
  release_url: string;
}

export interface WorkerEnv {
  REPORTS_DB: D1Database;
  GEMINI_API_KEY?: string;
  JEV_API_KEY?: string;
  RESPAN_API_KEY?: string;
  DECISION_PROVIDER?: "gemini" | "jev" | "respan";
  RATE_LIMIT_SALT?: string;
  MAX_REPORTS_PER_HOUR_PER_IP?: string;
  MAX_REPORTS_PER_DAY_PER_IP?: string;
  RELEASE_REPO?: string;
  MIN_APP_VERSION?: string;
}
