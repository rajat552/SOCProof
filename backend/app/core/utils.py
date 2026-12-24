import hashlib
import json
import re
from typing import Any


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def stable_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def check_json_depth(obj: Any, max_depth: int = 32) -> int:
    """Validate that nested dicts/lists do not exceed max_depth levels."""
    max_seen = 0
    stack: list[tuple[Any, int]] = [(obj, 1 if isinstance(obj, (dict, list)) else 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds maximum allowed ({max_depth}).")
        if depth > max_seen:
            max_seen = depth
        if isinstance(cur, dict):
            for val in cur.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return max_seen


def normalize_whitespace(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def safe_lower(value: str | None) -> str:
    return (value or "").strip().lower()


def get_by_path(obj: Any, path: str) -> Any:
    """Resolve dot/bracket-lite paths like event.process.command_line or raw.source_ip."""
    if obj is None or not path:
        return None
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
            else:
                # try case-insensitive key match
                match = None
                for k in cur.keys():
                    if str(k).lower() == part.lower():
                        match = k
                        break
                if match is None:
                    return None
                cur = cur[match]
        elif isinstance(cur, list):
            try:
                idx = int(part)
            except ValueError:
                return None
            if idx < 0 or idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            return None
    return cur


def flatten_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Return (path, string_value) pairs for evidence searching."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(flatten_strings(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = f"{prefix}.{i}" if prefix else str(i)
            out.extend(flatten_strings(v, p))
    elif isinstance(obj, (str, int, float, bool)):
        out.append((prefix, str(obj)))
    return out


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) in CSV exports."""
    s = "" if value is None else str(value)
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer|token|apikey|api_key|secret|password)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{8,})['\"]?")


def redact_sensitive_text(text: str) -> tuple[str, list[dict]]:
    """Produce a redacted preview of text for external-provider data-sharing review."""
    if not text:
        return "", []
    findings: list[dict] = []
    redacted = text

    def _sub_email(m: re.Match) -> str:
        findings.append({"type": "email", "original_preview": m.group(0)[:3] + "***"})
        return "[REDACTED_EMAIL]"

    def _sub_secret(m: re.Match) -> str:
        findings.append({"type": "credential_like", "key": m.group(1)})
        return f"{m.group(1)}=[REDACTED_SECRET]"

    redacted = _EMAIL_RE.sub(_sub_email, redacted)
    redacted = _BEARER_RE.sub(_sub_secret, redacted)
    return redacted, findings
