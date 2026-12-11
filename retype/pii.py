"""Fast, zero-dependency local personal-info (PII) and secret verifier.

Used strictly on-device before any explicit hotkey issue report can leave the
machine. If any personal identifier, credential, path, or secret-like token is
detected, upload is refused cleanly and the report remains local-only.
"""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit

# 1. Email addresses (requires a valid domain + TLD so @handles like @grok stay safe)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}"
    r"(?![A-Za-z0-9._%+\-])"
)

# 2. Phone numbers (Israeli mobile/landline/VoIP, +972, general international, NANP)
_IL_MOBILE_RE = re.compile(r"(?<!\d)05\d[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)")
_IL_LANDLINE_RE = re.compile(
    r"(?<!\d)(?:0[23489][-.\s]?\d{3}[-.\s]?\d{4}|07[2-9][-.\s]?\d{3}[-.\s]?\d{4})(?!\d)"
)
_IL_INTL_RE = re.compile(
    r"(?<!\d)(?:\+|00)972[-.\s]?0?(?:5\d|[23489]|7\d)[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)"
)
_INTL_PHONE_RE = re.compile(
    r"(?<!\w)\+[1-9]\d{0,2}[-.\s]?(?:\(\d{1,4}\)|\d{1,4})(?:[-.\s]?\d{2,4}){1,4}(?!\d)"
)
_NANP_PHONE_RE = re.compile(
    r"(?<!\d)(?:1[-.\s])?(?:\([2-9]\d{2}\)[-.\s]?|[2-9]\d{2}[-.\s])[2-9]\d{2}[-.\s]\d{4}(?!\d)"
)

# 3. Credit card candidates (13-19 digits, optionally grouped by spaces or hyphens)
_CC_CANDIDATE_RE = re.compile(r"(?<![\dA-Za-z])(?:\d[ -]?){13,19}(?![\dA-Za-z])")
_CC_GROUPED_RE = re.compile(
    r"(?<!\d)(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{3,4}|\d{4}[-\s]\d{6}[-\s]\d{5})(?!\d)"
)

# 4. Israeli ID (Teudat Zehut): 9 digits passing checksum or context-tagged 8-9 digits
_IL_ID_9_RE = re.compile(r"(?<!\d)(\d{8}-?\d)(?!\d)")
_IL_ID_CONTEXT_RE = re.compile(
    r"(?:ת[\"'״׳.]?ז\.?|תעודת\s*זהות|\b(?:tz|teudat\s+zehut|id\s*(?:number|num|no|#)?)\s*[:#=-]?)"
    r"\s*(\d{8,9}|\d{8}-\d)\b",
    re.IGNORECASE,
)

# 5. US SSNs
_SSN_RE = re.compile(
    r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"
)
_SSN_CONTEXT_RE = re.compile(
    r"\b(?:ssn|social\s+security(?:\s+number)?)\s*[:#=-]?\s*\d{3}[\s-]?\d{2}[\s-]?\d{4}\b",
    re.IGNORECASE,
)

# 6. IPv4 addresses (avoid version numbers prefixed with 'v' like v1.2.3.4)
_IPV4_RE = re.compile(
    r"(?<![\d.vV])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![\d.])"
)

# 7. URLs with query strings, auth credentials, or sensitive fragments
_SCHEME_URL_RE = re.compile(
    r"\b(?:https?|ftp|ftps|wss?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
    r"://[^\s<>\"'\)\]]+",
    re.IGNORECASE,
)
_BARE_URL_QUERY_RE = re.compile(
    r"\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,12}"
    r"/[^\s?]*\?[^\s#]+"
)
_SENSITIVE_FRAG_RE = re.compile(
    r"(?:^|[&#])(?:access_?token|id_?token|refresh_?token|token|api_?key|key|secret|auth|session|code)=",
    re.IGNORECASE,
)

# 8. API keys, JWTs, auth headers, private keys, generic secret assignments, hex secrets
_SECRET_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{16,}\b"),
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    re.compile(r"\b\d{8,11}:[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|"
        r"refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|"
        r"password|passwd|pwd)\s*(?:[:=]|is|was)\s*['\"]?[^\s'\"]{4,}",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[\s\"'(\[])(?:ה?סיסמה|ה?ססמה)\s*(?:[:=]|היא|is|was)\s*['\"]?[^\s'\"]{4,}",
        re.IGNORECASE,
    ),
)
_HEX_SECRET_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32,}(?![A-Za-z0-9])")

# 9. User home paths (macOS, Linux, Windows)
_UNIX_HOME_RE = re.compile(r"(?<!\w)/(?:Users|home)/[A-Za-z0-9._-]+")
_WIN_HOME_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]:[/\\]Users[/\\][^/\\\s]+", re.IGNORECASE)

# 10. IBAN candidates (validated via ISO 13616 MOD-97)
_IBAN_CANDIDATE_RE = re.compile(r"\b([A-Za-z]{2}\d{2}(?:[\s-]?[A-Za-z0-9]{2,4}){3,8})\b")

_PASSWORD_SYMBOLS = frozenset("!@#$%^&*+=~`|\\;:<>?")
_STRIP_PUNCT = ".,!?;:\"'()[]{}<>"


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _israeli_id_valid(digits: str) -> bool:
    if not digits.isdigit() or not (8 <= len(digits) <= 9):
        return False
    padded = digits.zfill(9)
    total = 0
    for idx, ch in enumerate(padded):
        v = int(ch) * (1 if idx % 2 == 0 else 2)
        if v > 9:
            v -= 9
        total += v
    return (total % 10) == 0


def _iban_mod97_valid(compact: str) -> bool:
    if not (15 <= len(compact) <= 34):
        return False
    if not (compact[:2].isalpha() and compact[2:4].isdigit() and compact[4:].isalnum()):
        return False
    bban = compact[4:]
    digit_count = sum(1 for c in bban if c.isdigit())
    if digit_count * 2 < len(bban):
        return False
    rearranged = compact[4:] + compact[:4]
    rem = 0
    for ch in rearranged.upper():
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55  # A=10 .. Z=35
            rem = (rem * 100 + val) % 97
    return rem == 1


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(token))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _digit_letter_transitions(token: str) -> int:
    prev = ""
    transitions = 0
    for ch in token:
        if ch.isdigit():
            cur = "d"
        elif ch.isalpha():
            cur = "a"
        else:
            cur = ""
        if cur and prev and cur != prev:
            transitions += 1
        if cur:
            prev = cur
    return transitions


def _is_ipv6_token(token: str) -> bool:
    cleaned = token.strip(_STRIP_PUNCT)
    if not cleaned:
        return False
    # Strip optional IPv6 port notation like [2001:db8::1]:8080
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end != -1:
            cleaned = cleaned[1:end]
    # Strip optional zone index (e.g. fe80::1%eth0)
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    if cleaned.count(":") < 2:
        return False
    if "::" not in cleaned and cleaned.count(":") < 3:
        return False
    try:
        ipaddress.IPv6Address(cleaned)
        return True
    except ValueError:
        return False


def _is_high_entropy_secret_token(raw_token: str) -> bool:
    tok = raw_token.strip(_STRIP_PUNCT)
    if len(tok) < 8:
        return False
    # Non-ASCII words (Hebrew, Arabic, accented prose, emoji) are not ASCII secrets
    if not tok.isascii():
        return False

    # Inspect path segments of plain URLs individually so clean URLs stay safe
    # while URLs containing random high-entropy invite/reset tokens are blocked.
    lower_tok = tok.lower()
    if "://" in lower_tok:
        try:
            parsed = urlsplit(tok)
        except ValueError:
            return False
        for seg in parsed.path.split("/"):
            if seg and _is_high_entropy_secret_token(seg):
                return True
        return False

    has_lower = any("a" <= c <= "z" for c in tok)
    has_upper = any("A" <= c <= "Z" for c in tok)
    has_digit = any("0" <= c <= "9" for c in tok)
    has_special = any(c in _PASSWORD_SYMBOLS for c in tok)
    classes = int(has_lower) + int(has_upper) + int(has_digit) + int(has_special)
    if classes < 2:
        return False

    entropy = _shannon_entropy(tok)

    # Rule A: classic 4-class password (e.g. P@ssw0rd!, K9$mP2#x)
    if len(tok) >= 8 and classes == 4 and entropy >= 2.7:
        return True

    # Rule B: 3-class password containing a genuine password symbol (e.g. admin$2026!, xk9#mp2$vl)
    if len(tok) >= 10 and classes >= 3 and has_special and entropy >= 3.1:
        return True

    # Rule C: 3-class mixed-case + digits random token (not natural names like iPhone15Pro / MacBookPro2026)
    transitions = _digit_letter_transitions(tok)
    if len(tok) >= 12 and has_lower and has_upper and has_digit and transitions >= 3 and entropy >= 3.4:
        return True

    # Rule D: long random alphanumeric secret/token (e.g. 16+ chars with interleaved digits)
    if len(tok) >= 16 and has_digit and (has_lower or has_upper) and transitions >= 4 and entropy >= 3.5:
        return True

    return False


def _has_phone_number(text: str) -> bool:
    if _IL_MOBILE_RE.search(text) or _IL_LANDLINE_RE.search(text) or _IL_INTL_RE.search(text):
        return True
    if _NANP_PHONE_RE.search(text):
        return True
    for m in _INTL_PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 8 <= len(digits) <= 15:
            return True
    return False


def _has_credit_card(text: str) -> bool:
    if _CC_GROUPED_RE.search(text):
        return True
    for m in _CC_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and len(set(digits)) >= 2 and _luhn_valid(digits):
            return True
    return False


def _has_israeli_id(text: str) -> bool:
    if _IL_ID_CONTEXT_RE.search(text):
        return True
    for m in _IL_ID_9_RE.finditer(text):
        digits = m.group(1).replace("-", "")
        if (
            len(digits) == 9
            and len(set(digits)) >= 3
            and not digits.startswith("0000")
            and _israeli_id_valid(digits)
        ):
            return True
    return False


def _has_url_with_params_or_auth(text: str) -> bool:
    if _BARE_URL_QUERY_RE.search(text):
        return True
    for m in _SCHEME_URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,!?;:")
        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            continue
        if parsed.username is not None or parsed.password is not None:
            return True
        if parsed.query:
            return True
        if parsed.fragment and _SENSITIVE_FRAG_RE.search(parsed.fragment):
            return True
    return False


def _has_secret_or_token(text: str) -> bool:
    for pat in _SECRET_PATTERNS:
        if pat.search(text):
            return True
    for m in _HEX_SECRET_RE.finditer(text):
        tok = m.group(0)
        if (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)) or len(tok) >= 40:
            return True
    return False


def _has_iban(text: str) -> bool:
    for m in _IBAN_CANDIDATE_RE.finditer(text):
        compact = re.sub(r"[\s-]+", "", m.group(1)).upper()
        if _iban_mod97_valid(compact):
            return True
    return False


def check_pii(text: str, *, check_high_entropy: bool = True) -> Dict[str, Any]:
    """Run strict local personal-info & secret checks on ``text``.

    Returns ``{"safe": bool, "reasons": list[str]}``.
    """
    if not text:
        return {"safe": True, "reasons": []}

    reasons: List[str] = []

    if _EMAIL_RE.search(text):
        reasons.append("email")

    if _has_phone_number(text):
        reasons.append("phone_number")

    if _has_credit_card(text):
        reasons.append("credit_card")

    if _has_israeli_id(text):
        reasons.append("israeli_id")

    if _SSN_RE.search(text) or _SSN_CONTEXT_RE.search(text):
        reasons.append("ssn")

    has_ip = bool(_IPV4_RE.search(text))
    if not has_ip and ":" in text:
        for raw_tok in text.split():
            if _is_ipv6_token(raw_tok):
                has_ip = True
                break
    if has_ip:
        reasons.append("ip_address")

    if _has_url_with_params_or_auth(text):
        reasons.append("url_with_params_or_auth")

    if _has_secret_or_token(text):
        reasons.append("secret_or_token")

    if _UNIX_HOME_RE.search(text) or _WIN_HOME_RE.search(text):
        reasons.append("user_home_path")

    if _has_iban(text):
        reasons.append("iban")

    if check_high_entropy:
        for raw_tok in text.split():
            if _is_high_entropy_secret_token(raw_tok):
                reasons.append("high_entropy_token")
                break

    return {"safe": len(reasons) == 0, "reasons": reasons}


_DECISION_PREFIX_RE = re.compile(r"^[a-z_]+\[[a-z0-9_>-]+\]:", re.IGNORECASE)
_DECISION_REASON_START_RE = re.compile(r"^[a-z][a-z0-9_-]*(?:[:(]|$)", re.IGNORECASE)


def _strip_trailing_decision_reason(item: str) -> str:
    """Strip a trailing balanced detector reason like '(typo:swap(z:3.0->7.7, Δlm:+1.37))'."""
    if not item.endswith(")"):
        return item
    depth = 0
    open_idx = -1
    for i in range(len(item) - 1, -1, -1):
        ch = item[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                open_idx = i
                break
    if open_idx <= 0:
        return item
    inner = item[open_idx + 1 : -1].strip()
    if _DECISION_REASON_START_RE.match(inner):
        return item[:open_idx]
    return item


def _extract_decision_summary_user_tokens(summary: str) -> List[str]:
    """Extract user-typed tokens from ``summarize_recent_decisions`` output without
    internal formatting wrappers (`kind[layout]:`, `->`, `(typo:...)` score traces)."""
    tokens: List[str] = []
    for raw_item in summary.split(";"):
        item = raw_item.strip()
        if not item:
            continue
        item = _DECISION_PREFIX_RE.sub("", item, count=1)
        item = _strip_trailing_decision_reason(item)
        for part in item.replace("->", " ").split():
            if part:
                tokens.append(part)
    return tokens


def check_decision_summary_pii(summary: str) -> Dict[str, Any]:
    """Check ``recent_decisions_summary`` for PII/secrets without false-positiving on
    retype's own numeric detector traces (e.g. ``typo_fix[us]:teh->the(typo:swap(z:3.0->7.7))``)."""
    if not summary:
        return {"safe": True, "reasons": []}
    base = check_pii(summary, check_high_entropy=False)
    reasons = list(base["reasons"])
    for tok in _extract_decision_summary_user_tokens(summary):
        if _is_high_entropy_secret_token(tok):
            if "high_entropy_token" not in reasons:
                reasons.append("high_entropy_token")
            break
    return {"safe": len(reasons) == 0, "reasons": reasons}


def check_texts_pii(texts: Iterable[str]) -> Dict[str, Any]:
    """Run ``check_pii`` across multiple text fields and combine deduplicated reasons."""
    combined_reasons: List[str] = []
    seen = set()
    for t in texts:
        if not t:
            continue
        res = check_pii(t)
        for reason in res["reasons"]:
            if reason not in seen:
                seen.add(reason)
                combined_reasons.append(reason)
    return {"safe": len(combined_reasons) == 0, "reasons": combined_reasons}


def is_safe_to_upload(text: str) -> bool:
    """Return True only when ``check_pii(text)`` reports zero PII/secret findings."""
    return bool(check_pii(text)["safe"])
