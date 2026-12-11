import type { NormalizedOS, ValidatedReportPayload } from "./types.ts";

export const MAX_RAW_BODY_BYTES = 4096;
export const MAX_SENTENCE_CHARS = 500;
export const MAX_SUMMARY_CHARS = 600;

const ALLOWED_KEYS = new Set([
  "sentence",
  "layout",
  "app_version",
  "os",
  "recent_decisions_summary",
  "pii_verified_local",
]);

const LAYOUT_RE = /^[a-z0-9_>-]{1,16}$/i;
const VERSION_RE = /^[0-9A-Za-z._+-]{1,32}$/;
// Disallow C0/C1 control characters except tab/newline inside summary
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/;

export class ValidationError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status = 400, code = "invalid_payload") {
    super(message);
    this.name = "ValidationError";
    this.status = status;
    this.code = code;
  }
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function normalizeOs(raw: string): NormalizedOS | null {
  const lower = raw.trim().toLowerCase();
  if (lower === "linux") return "linux";
  if (lower === "macos" || lower === "darwin" || lower === "osx") return "macos";
  if (lower === "windows" || lower === "win32" || lower === "win") return "windows";
  return null;
}

export function canonicalizeSentenceForHash(sentence: string, layout: string): string {
  const collapsed = sentence
    .normalize("NFC")
    .trim()
    .replace(/\s+/g, " ")
    .toLowerCase();
  return `${layout.trim().toLowerCase()}\u0000${collapsed}`;
}

export async function readBoundedJsonBody(request: Request): Promise<unknown> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new ValidationError("Content-Type must be application/json", 415, "unsupported_media_type");
  }

  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsedLen = Number(contentLength);
    if (Number.isFinite(parsedLen) && parsedLen > MAX_RAW_BODY_BYTES) {
      throw new ValidationError(
        `Request body exceeds maximum size of ${MAX_RAW_BODY_BYTES} bytes`,
        413,
        "payload_too_large",
      );
    }
  }

  const buffer = await request.arrayBuffer();
  if (buffer.byteLength === 0) {
    throw new ValidationError("Request body cannot be empty", 400, "empty_body");
  }
  if (buffer.byteLength > MAX_RAW_BODY_BYTES) {
    throw new ValidationError(
      `Request body exceeds maximum size of ${MAX_RAW_BODY_BYTES} bytes`,
      413,
      "payload_too_large",
    );
  }

  const text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  try {
    return JSON.parse(text);
  } catch {
    throw new ValidationError("Request body is not valid JSON", 400, "invalid_json");
  }
}

export async function validateReportPayload(raw: unknown): Promise<ValidatedReportPayload> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new ValidationError("Payload must be a JSON object");
  }

  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(key)) {
      throw new ValidationError(`Unexpected field: ${key}`);
    }
  }

  if (obj.pii_verified_local !== true) {
    throw new ValidationError(
      "Client must confirm local PII verification (pii_verified_local: true)",
      400,
      "pii_not_verified_local",
    );
  }

  if (typeof obj.sentence !== "string") {
    throw new ValidationError("Field 'sentence' must be a string");
  }
  const sentence = obj.sentence.normalize("NFC").replace(/\r\n?/g, "\n").trim();
  if (sentence.length === 0) {
    throw new ValidationError("Field 'sentence' cannot be empty");
  }
  if (sentence.length > MAX_SENTENCE_CHARS) {
    throw new ValidationError(
      `Field 'sentence' exceeds maximum length of ${MAX_SENTENCE_CHARS} characters`,
      413,
      "sentence_too_long",
    );
  }
  if (CONTROL_CHAR_RE.test(sentence)) {
    throw new ValidationError("Field 'sentence' contains disallowed control characters");
  }

  if (typeof obj.layout !== "string" || !LAYOUT_RE.test(obj.layout.trim())) {
    throw new ValidationError("Field 'layout' must be a short layout code (e.g. 'us', 'il', 'us->il')");
  }
  const layout = obj.layout.trim().toLowerCase();

  if (typeof obj.app_version !== "string" || !VERSION_RE.test(obj.app_version.trim())) {
    throw new ValidationError("Field 'app_version' must be a valid version string");
  }
  const appVersion = obj.app_version.trim();

  if (typeof obj.os !== "string") {
    throw new ValidationError("Field 'os' must be a string");
  }
  const os = normalizeOs(obj.os);
  if (!os) {
    throw new ValidationError("Field 'os' must be one of: linux, macos, windows");
  }

  let recentSummary: string | null = null;
  if (obj.recent_decisions_summary !== undefined && obj.recent_decisions_summary !== null) {
    if (typeof obj.recent_decisions_summary !== "string") {
      throw new ValidationError("Field 'recent_decisions_summary' must be a string if provided");
    }
    const trimmed = obj.recent_decisions_summary.normalize("NFC").replace(/\r\n?/g, "\n").trim();
    if (trimmed.length > MAX_SUMMARY_CHARS) {
      throw new ValidationError(
        `Field 'recent_decisions_summary' exceeds maximum length of ${MAX_SUMMARY_CHARS} characters`,
        413,
        "summary_too_long",
      );
    }
    if (CONTROL_CHAR_RE.test(trimmed)) {
      throw new ValidationError(
        "Field 'recent_decisions_summary' contains disallowed control characters",
      );
    }
    recentSummary = trimmed.length > 0 ? trimmed : null;
  }

  const sentenceHash = await sha256Hex(canonicalizeSentenceForHash(sentence, layout));

  return {
    sentence,
    layout,
    app_version: appVersion,
    os,
    recent_decisions_summary: recentSummary,
    pii_verified_local: true,
    sentence_hash: sentenceHash,
  };
}
