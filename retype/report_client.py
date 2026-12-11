"""Explicit hotkey issue-report client (zero external dependencies).

Normal typing NEVER calls this module. Network upload happens ONLY when the
user explicitly triggers the report hotkey (e.g. Double-tap Right Ctrl),
``reporting_enabled`` is True, and the strict local personal-info verifier
(``retype.pii``) confirms the bounded sentence snippet contains no PII or
secrets. Uploaded reports stay strictly private inside Cloudflare D1 and are
never posted to public GitHub issues.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from . import __version__
from .paths import is_frozen
from .pii import check_decision_summary_pii, check_pii
from .reports import extract_contextual_sentence, summarize_recent_decisions

log = logging.getLogger("retype.report_client")

DEFAULT_REPORT_ENDPOINT = "https://reports.retype.uriv.me/v1/report"
DEFAULT_DOWNLOAD_URL = "https://retype.uriv.me"
REPORT_TIMEOUT_S = 5.0
REPORT_ENV_VAR = "RETYPE_REPORT_URL"
MAX_WIRE_SENTENCE_CHARS = 500
MAX_WIRE_SUMMARY_CHARS = 600
_LAYOUT_CODE_RE = re.compile(r"^[a-z0-9_>-]{1,16}$", re.IGNORECASE)


@dataclass(frozen=True)
class ReportPreparation:
    should_upload: bool
    status: str  # "ready", "disabled", "empty", "blocked_pii", "invalid_endpoint"
    endpoint: str = ""
    payload: Optional[Dict[str, Any]] = None
    pii_reasons: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ReportUploadResult:
    uploaded: bool
    status: str  # "uploaded", "outdated_version", "blocked_pii", "empty", "invalid_endpoint", "http_error", "network_error"
    http_status: Optional[int] = None
    error: str = ""
    pii_reasons: List[str] = field(default_factory=list)
    latest_version: str = ""
    download_url: str = ""
    server_message: str = ""


def format_update_notification(
    result: ReportUploadResult,
    *,
    current_version: Optional[str] = None,
    frozen: Optional[bool] = None,
    platform_str: Optional[str] = None,
) -> str:
    """Build a clear desktop notification when report intake asks the user to update first."""
    latest = (result.latest_version or "").strip()
    url = (result.download_url or DEFAULT_DOWNLOAD_URL).strip()
    cur = (current_version or __version__).strip()
    is_pkg = is_frozen() if frozen is None else bool(frozen)
    plat = sys.platform if platform_str is None else platform_str
    ver_label = f"v{latest}" if latest and not latest.lower().startswith("v") else (latest or "a newer version")
    if is_pkg:
        return (
            f"Retype {ver_label} is available (you have {cur}). "
            f"Download the latest installer at {url} and report again if this still happens."
        )
    cmd = "python -m retype update" if plat == "win32" else "retype update"
    return (
        f"Retype {ver_label} is available (you have {cur}). "
        f"Run '{cmd}' (or download at {url}) and report again if this still happens."
    )


def _parse_outdated_response(raw_bytes: bytes, status_code: Optional[int]) -> Optional[ReportUploadResult]:
    if not raw_bytes:
        if status_code == 426:
            return ReportUploadResult(
                uploaded=False,
                status="outdated_version",
                http_status=426,
                download_url=DEFAULT_DOWNLOAD_URL,
            )
        return None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, dict) and (
        parsed.get("status") == "outdated_version"
        or parsed.get("error") == "outdated_version"
        or status_code == 426
    ):
        return ReportUploadResult(
            uploaded=False,
            status="outdated_version",
            http_status=int(status_code) if status_code is not None else None,
            latest_version=str(parsed.get("latest_version") or "").strip(),
            download_url=str(parsed.get("download_url") or DEFAULT_DOWNLOAD_URL).strip(),
            server_message=str(parsed.get("message") or "").strip(),
        )
    return None


def normalized_os_name(platform_str: Optional[str] = None) -> str:
    plat = sys.platform if platform_str is None else platform_str
    if plat.startswith("linux"):
        return "linux"
    if plat == "darwin":
        return "macos"
    if plat == "win32":
        return "windows"
    return str(plat)


def resolve_report_endpoint(config_endpoint: str = "") -> str:
    env_url = os.environ.get(REPORT_ENV_VAR, "").strip()
    if env_url:
        return env_url
    cfg_url = str(config_endpoint or "").strip()
    if cfg_url:
        return cfg_url
    return DEFAULT_REPORT_ENDPOINT


def _is_valid_http_endpoint(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _normalize_layout(raw: Any) -> str:
    val = str(raw or "").strip().lower()
    if _LAYOUT_CODE_RE.match(val):
        return val
    return "unknown"


def build_report_payload(
    snapshot: Dict[str, Any],
    *,
    app_version: Optional[str] = None,
    os_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct the minimal JSON upload payload from a local FlightRecorder snapshot."""
    sentence = extract_contextual_sentence(snapshot)[:MAX_WIRE_SENTENCE_CHARS].strip()
    recent_decisions_summary = summarize_recent_decisions(snapshot.get("decisions") or [])[
        :MAX_WIRE_SUMMARY_CHARS
    ].strip()
    layout = _normalize_layout(snapshot.get("current_layout") or snapshot.get("initial_layout"))
    return {
        "sentence": sentence,
        "layout": layout,
        "app_version": str(app_version or __version__).strip(),
        "os": os_name or normalized_os_name(),
        "recent_decisions_summary": recent_decisions_summary,
        "pii_verified_local": True,
    }


def _check_report_fields_pii(sentence: str, decisions_summary: str) -> Dict[str, Any]:
    reasons: List[str] = []
    seen = set()
    for res in (check_pii(sentence), check_decision_summary_pii(decisions_summary)):
        for reason in res["reasons"]:
            if reason not in seen:
                seen.add(reason)
                reasons.append(reason)
    return {"safe": len(reasons) == 0, "reasons": reasons}


def prepare_report_upload(
    snapshot: Dict[str, Any],
    *,
    reporting_enabled: bool = True,
    config_endpoint: str = "",
    app_version: Optional[str] = None,
    os_name: Optional[str] = None,
) -> ReportPreparation:
    """Validate toggle, extract bounded sentence, and run strict local PII verification."""
    if not reporting_enabled:
        return ReportPreparation(should_upload=False, status="disabled")

    payload = build_report_payload(
        snapshot,
        app_version=app_version,
        os_name=os_name,
    )
    if not str(payload.get("sentence") or "").strip():
        return ReportPreparation(should_upload=False, status="empty")

    pii = _check_report_fields_pii(
        str(payload.get("sentence") or ""),
        str(payload.get("recent_decisions_summary") or ""),
    )
    if not pii["safe"]:
        return ReportPreparation(
            should_upload=False,
            status="blocked_pii",
            pii_reasons=list(pii["reasons"]),
        )

    endpoint = resolve_report_endpoint(config_endpoint)
    if not _is_valid_http_endpoint(endpoint):
        return ReportPreparation(
            should_upload=False,
            status="invalid_endpoint",
            endpoint=endpoint,
        )

    return ReportPreparation(
        should_upload=True,
        status="ready",
        endpoint=endpoint,
        payload=payload,
    )


def submit_report(
    payload: Dict[str, Any],
    *,
    endpoint: str = "",
    timeout: float = REPORT_TIMEOUT_S,
) -> ReportUploadResult:
    """Synchronously POST a locally PII-verified report payload using stdlib urllib.request.

    Always re-runs ``check_texts_pii`` locally as defense-in-depth before any
    network call can occur.
    """
    sentence = str(payload.get("sentence") or "").strip()
    decisions_summary = str(payload.get("recent_decisions_summary") or "")
    if not sentence:
        return ReportUploadResult(uploaded=False, status="empty")

    pii = _check_report_fields_pii(sentence, decisions_summary)
    if not pii["safe"]:
        log.info("Refused report upload due to local PII check: %s", ", ".join(pii["reasons"]))
        return ReportUploadResult(
            uploaded=False,
            status="blocked_pii",
            pii_reasons=list(pii["reasons"]),
        )

    target = resolve_report_endpoint(endpoint)
    if not _is_valid_http_endpoint(target):
        return ReportUploadResult(
            uploaded=False,
            status="invalid_endpoint",
            error=f"Invalid report endpoint: {target!r}",
        )

    wire_payload: Dict[str, Any] = {
        "sentence": sentence[:MAX_WIRE_SENTENCE_CHARS].strip(),
        "layout": _normalize_layout(payload.get("layout")),
        "app_version": str(payload.get("app_version") or __version__).strip(),
        "os": str(payload.get("os") or normalized_os_name()).strip().lower(),
        "recent_decisions_summary": decisions_summary[:MAX_WIRE_SUMMARY_CHARS].strip(),
        "pii_verified_local": True,
    }
    body = json.dumps(wire_payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        target,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"retype/{wire_payload['app_version']}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=float(timeout)) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            raw_resp = b""
            try:
                raw_resp = resp.read(4096) or b""
            except Exception:
                raw_resp = b""
            outdated = _parse_outdated_response(
                raw_resp, int(status_code) if status_code is not None else None
            )
            if outdated is not None:
                return outdated
            if status_code is not None and 200 <= int(status_code) < 300:
                return ReportUploadResult(
                    uploaded=True,
                    status="uploaded",
                    http_status=int(status_code),
                )
            return ReportUploadResult(
                uploaded=False,
                status="http_error",
                http_status=int(status_code) if status_code is not None else None,
                error=f"Unexpected HTTP status {status_code}",
            )
    except urllib.error.HTTPError as exc:
        err_body = b""
        try:
            err_body = exc.read(4096) or b""
        except Exception:
            err_body = b""
        outdated = _parse_outdated_response(err_body, int(exc.code))
        if outdated is not None:
            log.info(
                "Issue report skipped: newer retype version available (%s)",
                outdated.latest_version or "unknown",
            )
            return outdated
        log.debug("Issue report upload returned HTTP %s: %s", exc.code, exc)
        return ReportUploadResult(
            uploaded=False,
            status="http_error",
            http_status=int(exc.code),
            error=str(exc),
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        log.debug("Issue report upload failed (kept locally): %s", exc)
        return ReportUploadResult(
            uploaded=False,
            status="network_error",
            error=str(exc),
        )


def submit_report_async(
    payload: Dict[str, Any],
    *,
    endpoint: str = "",
    timeout: float = REPORT_TIMEOUT_S,
    on_done: Optional[Callable[[ReportUploadResult], None]] = None,
) -> Optional[threading.Thread]:
    """Upload a report in a non-blocking daemon thread so typing never stalls.

    Performs local PII verification synchronously first; if blocked or empty,
    invokes ``on_done`` (if supplied) and returns ``None`` without spawning a thread.
    """
    sentence = str(payload.get("sentence") or "").strip()
    decisions_summary = str(payload.get("recent_decisions_summary") or "")
    if not sentence:
        res = ReportUploadResult(uploaded=False, status="empty")
        if on_done is not None:
            try:
                on_done(res)
            except Exception:
                pass
        return None

    pii = _check_report_fields_pii(sentence, decisions_summary)
    if not pii["safe"]:
        res = ReportUploadResult(
            uploaded=False,
            status="blocked_pii",
            pii_reasons=list(pii["reasons"]),
        )
        if on_done is not None:
            try:
                on_done(res)
            except Exception:
                pass
        return None

    target = resolve_report_endpoint(endpoint)
    if not _is_valid_http_endpoint(target):
        res = ReportUploadResult(
            uploaded=False,
            status="invalid_endpoint",
            error=f"Invalid report endpoint: {target!r}",
        )
        if on_done is not None:
            try:
                on_done(res)
            except Exception:
                pass
        return None

    def _worker() -> None:
        result = submit_report(payload, endpoint=target, timeout=timeout)
        if on_done is not None:
            try:
                on_done(result)
            except Exception:
                pass

    thread = threading.Thread(
        target=_worker,
        name="retype-report-upload",
        daemon=True,
    )
    thread.start()
    return thread
