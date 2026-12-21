import re
import ipaddress
from urllib.parse import urlparse
from backend.app.core.utils import flatten_strings, safe_lower


IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[A-Za-z]{2,})\b"),
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE),
}


def normalize_ioc(ioc_type: str, value: str) -> str:
    v = (value or "").strip().strip('"\',')
    t = safe_lower(ioc_type)
    if t in ("ipv4", "ipv6", "domain"):
        return v.lower()
    if t in ("md5", "sha1", "sha256"):
        return v.lower()
    if t == "url":
        return v.rstrip(').,')
    return v


def validate_ioc(ioc_type: str, value: str) -> tuple[bool, str | None]:
    t = safe_lower(ioc_type)
    v = value.strip()
    try:
        if t == "ipv4":
            ipaddress.IPv4Address(v); return True, None
        if t == "ipv6":
            ipaddress.IPv6Address(v); return True, None
        if t == "domain":
            if not IOC_PATTERNS["domain"].fullmatch(v):
                return False, "invalid_domain_format"
            return True, None
        if t == "url":
            p = urlparse(v)
            if p.scheme not in ("http", "https") or not p.netloc:
                return False, "invalid_url_format"
            return True, None
        if t in ("md5", "sha1", "sha256"):
            n = {"md5": 32, "sha1": 40, "sha256": 64}[t]
            if not re.fullmatch(rf"[a-fA-F0-9]{{{n}}}", v):
                return False, f"invalid_{t}_format"
            return True, None
        # generic types accepted
        return True, None
    except Exception:
        return False, "invalid_format"


def find_value_in_event(event: dict, value: str) -> list[str]:
    v = safe_lower(value)
    if not v:
        return []
    paths = []
    for path, sval in flatten_strings(event):
        if v == safe_lower(sval) or (len(v) > 3 and v in safe_lower(sval)):
            paths.append(path)
    # de-dupe preserve order
    seen = set(); out=[]
    for p in paths:
        if p not in seen:
            out.append(p); seen.add(p)
    return out


def verify_ioc(ioc: dict, canonical_payload: dict) -> dict:
    ioc_type = ioc.get("type", "other")
    raw_value = str(ioc.get("value", "")).strip()
    norm = normalize_ioc(ioc_type, raw_value)
    valid, reason = validate_ioc(ioc_type, norm)
    evidence_refs = ioc.get("evidence_refs") or []
    matched_paths: list[str] = []
    # search all events
    for ev in canonical_payload.get("events", []):
        matched_paths.extend(find_value_in_event(ev, norm))
    # also search top-level
    if not matched_paths:
        matched_paths.extend(find_value_in_event(canonical_payload, norm))

    if not valid:
        status = "malformed"
    elif matched_paths:
        status = "supported"
    else:
        status = "unsupported"

    return {
        "ioc_type": ioc_type,
        "value": raw_value,
        "normalized": norm,
        "valid": valid,
        "validation_reason": reason,
        "status": status,
        "matched_paths": matched_paths[:10],
        "reported_evidence_refs": evidence_refs,
    }
