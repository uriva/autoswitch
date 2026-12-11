import type { PiiCheckResult } from "./types.ts";

// Deterministic defense-in-depth PII and secret detector (server-side second pass).
// Designed to block personal data and credentials without false-positiving on normal
// English/Hebrew typing reports (e.g. "definately wroks teh akuo ,usv/").

const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,15}\b/;
const URL_RE = /\b(?:https?:\/\/|ftp:\/\/|www\.)\S+/i;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/;
const US_SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/;
const PHONE_INTL_OR_FORMATTED_RE =
  /(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4}|\b0[2-9]\d[\s.-]?\d{3}[\s.-]?\d{4}\b|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}\b|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)/;
const CREDIT_CARD_CANDIDATE_RE = /\b(?:\d[\s-]?){13,19}\b/g;
const ISRAELI_ID_CANDIDATE_RE = /\b\d{9}\b/g;

const SECRET_PREFIX_RE =
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/;
const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const CREDENTIAL_ASSIGN_RE =
  /\b(?:password|passwd|pwd|passcode|pin|secret|api[_-]?key|access[_-]?token|auth[_-]?token|bearer)\s*(?:is|was|:|=)\s*\S+/i;
const HEBREW_CREDENTIAL_ASSIGN_RE =
  /(?:^|[\s"'(\[])(?:ה?סיסמה|ה?ססמה)\s*(?:היא|is|was|:|=)\s*\S+/i;
const HIGH_ENTROPY_HEX_RE = /\b[0-9a-fA-F]{32,}\b/;
const HIGH_ENTROPY_TOKEN_RE = /\b(?=[A-Za-z0-9+/_-]{24,}\b)(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9+/_-]{24,}\b/;
const HOME_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._ -]+)/;
const PERSONAL_CONTACT_PHRASE_RE =
  /\b(?:call me at|text me at|reach me at|email me at|my phone(?:\s+number)?\s+is|my email(?:\s+address)?\s+is|my address is|my ssn is|live at \d{1,5}\s+[A-Z][a-z]+)\b/i;

function passesLuhn(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let n = Number(digitsOnly[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function passesIsraeliIdChecksum(nineDigits: string): boolean {
  if (!/^\d{9}$/.test(nineDigits)) return false;
  // Ignore trivial sequences like 000000000 or 123456789
  if (/^(\d)\1{8}$/.test(nineDigits) || nineDigits === "123456789") return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    let inc = Number(nineDigits[i]) * ((i % 2) + 1);
    if (inc > 9) inc -= 9;
    sum += inc;
  }
  return sum % 10 === 0;
}

function hasCreditCard(text: string): boolean {
  CREDIT_CARD_CANDIDATE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CREDIT_CARD_CANDIDATE_RE.exec(text)) !== null) {
    const digits = match[0].replace(/[\s-]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      return true;
    }
  }
  return false;
}

function hasIsraeliNationalId(text: string): boolean {
  ISRAELI_ID_CANDIDATE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ISRAELI_ID_CANDIDATE_RE.exec(text)) !== null) {
    if (passesIsraeliIdChecksum(match[0])) {
      return true;
    }
  }
  return false;
}

export function scanTextForPii(text: string): PiiCheckResult {
  const reasons: string[] = [];

  if (EMAIL_RE.test(text)) reasons.push("email_address");
  if (URL_RE.test(text)) reasons.push("url_or_link");
  if (IPV4_RE.test(text)) reasons.push("ip_address");
  if (US_SSN_RE.test(text)) reasons.push("us_ssn");
  if (PHONE_INTL_OR_FORMATTED_RE.test(text)) reasons.push("phone_number");
  if (hasCreditCard(text)) reasons.push("credit_card_number");
  if (hasIsraeliNationalId(text)) reasons.push("national_id_number");
  if (SECRET_PREFIX_RE.test(text) || PRIVATE_KEY_RE.test(text)) reasons.push("api_key_or_secret");
  if (CREDENTIAL_ASSIGN_RE.test(text) || HEBREW_CREDENTIAL_ASSIGN_RE.test(text)) {
    reasons.push("credential_disclosure");
  }
  if (HIGH_ENTROPY_HEX_RE.test(text) || HIGH_ENTROPY_TOKEN_RE.test(text)) {
    reasons.push("high_entropy_token");
  }
  if (HOME_PATH_RE.test(text)) reasons.push("local_user_path");
  if (PERSONAL_CONTACT_PHRASE_RE.test(text)) reasons.push("personal_contact_phrase");

  return {
    ok: reasons.length === 0,
    reasons,
  };
}

export function verifyReportPii(
  sentence: string,
  recentDecisionsSummary: string | null,
): PiiCheckResult {
  const sentenceRes = scanTextForPii(sentence);
  const summaryRes = recentDecisionsSummary ? scanTextForPii(recentDecisionsSummary) : { ok: true, reasons: [] };

  const combined = new Set<string>([
    ...sentenceRes.reasons,
    ...summaryRes.reasons.map((r) => `summary:${r}`),
  ]);

  return {
    ok: combined.size === 0,
    reasons: Array.from(combined),
  };
}
