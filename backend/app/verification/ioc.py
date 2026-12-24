from __future__ import annotations
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse
from backend.app.core.utils import flatten_strings, get_by_path, safe_lower


IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[A-Za-z]{2,})\b"),
    "url": re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE),
    "attack_id": re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE),
}

_NON_DOMAIN_FILE_EXTS = {
    "exe", "dll", "ps1", "bat", "cmd", "vbs", "vba", "js", "py", "sh",
    "dmp", "log", "txt", "json", "csv", "xml", "yml", "yaml", "pdf",
    "doc", "docx", "xls", "xlsx", "zip", "gz", "tar", "rar", "7z",
    "lnk", "sys", "ini", "cfg", "conf", "tmp", "dat", "bin", "msi", "jar",
    "locked", "enc", "rtf",
}

_IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])(?:\[[0-9a-fA-F:]+\]|[0-9a-fA-F:]{3,39})(?![A-Za-z0-9:])")


def _try_canonical_ipv6(raw: str) -> str | None:
    s = (raw or "").strip().strip("[]'\",;")
    # Handle [ipv6]:port or plain ipv6
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    elif s.count(":") == 2 and re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", s):
        # Timestamp like 10:15:00
        return None
    if "::" not in s and s.count(":") < 3:
        return None
    try:
        return str(ipaddress.IPv6Address(s))
    except Exception:
        return None


def normalize_ioc(ioc_type: str, value: str) -> str:
    v = (value or "").strip().strip("\"',")
    t = safe_lower(ioc_type)
    if t == "ipv6":
        canon = _try_canonical_ipv6(v)
        return canon if canon is not None else v.lower()
    if t == "ipv4":
        try:
            return str(ipaddress.IPv4Address(v))
        except Exception:
            return v.lower()
    if t in ("domain", "md5", "sha1", "sha256"):
        return v.lower()
    if t == "cve":
        return v.upper()
    if t == "url":
        return v.rstrip(").,")
    return v


def validate_ioc(ioc_type: str, value: str) -> tuple[bool, str | None]:
    t = safe_lower(ioc_type)
    v = (value or "").strip()
    try:
        if t == "ipv4":
            ipaddress.IPv4Address(v)
            return True, None
        if t == "ipv6":
            ipaddress.IPv6Address(v.strip("[]"))
            return True, None
        if t == "domain":
            if not IOC_PATTERNS["domain"].fullmatch(v):
                return False, "invalid_domain_format"
            return True, None
        if t == "url":
            p = urlparse(v)
            if p.scheme not in ("http", "https") or not p.netloc:
                return False, "invalid_url_format"
            return True, None
        if t == "cve":
            if not IOC_PATTERNS["cve"].fullmatch(v):
                return False, "invalid_cve_format"
            return True, None
        if t in ("md5", "sha1", "sha256"):
            n = {"md5": 32, "sha1": 40, "sha256": 64}[t]
            if not re.fullmatch(rf"[a-fA-F0-9]{{{n}}}", v):
                return False, f"invalid_{t}_format"
            return True, None
        return True, None
    except Exception:
        return False, "invalid_format"


def _boundary_match_in_text(text: str, norm_value: str, ioc_type: str | None = None) -> bool:
    """Boundary-aware IOC matching so 10.0.0.1 does not match 10.0.0.12."""
    if not text or not norm_value:
        return False
    t = safe_lower(ioc_type)
    text_s = str(text)

    if t == "ipv6" or (not t and _try_canonical_ipv6(norm_value) is not None):
        target_v6 = _try_canonical_ipv6(norm_value)
        if target_v6 is None:
            return False
        if _try_canonical_ipv6(text_s) == target_v6:
            return True
        for m in _IPV6_CANDIDATE_RE.finditer(text_s):
            cand = _try_canonical_ipv6(m.group(0))
            if cand == target_v6:
                return True
        return False

    if t == "ipv4" or (not t and IOC_PATTERNS["ipv4"].fullmatch(norm_value)):
        pat = re.compile(rf"(?<![0-9.]){re.escape(norm_value)}(?![0-9.])")
        return bool(pat.search(text_s))

    if t == "domain":
        pat = re.compile(rf"(?<![A-Za-z0-9.-]){re.escape(norm_value)}(?![A-Za-z0-9.-])", re.IGNORECASE)
        return bool(pat.search(text_s))

    if t in ("md5", "sha1", "sha256", "cve", "attack_id"):
        pat = re.compile(rf"(?<![A-Za-z0-9-]){re.escape(norm_value)}(?![A-Za-z0-9-])", re.IGNORECASE)
        return bool(pat.search(text_s))

    if t == "url":
        if safe_lower(text_s) == safe_lower(norm_value):
            return True
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(norm_value)}(?=$|[\s\"'<>),;])", re.IGNORECASE)
        return bool(pat.search(text_s))

    if safe_lower(text_s) == safe_lower(norm_value):
        return True
    if len(norm_value) > 3:
        pat = re.compile(rf"(?<![A-Za-z0-9_.-]){re.escape(norm_value)}(?![A-Za-z0-9_.-])", re.IGNORECASE)
        return bool(pat.search(text_s))
    return False


def find_value_in_event(event: dict, value: str, ioc_type: str | None = None) -> list[str]:
    norm = normalize_ioc(ioc_type or "other", value)
    if not norm:
        return []
    paths: list[str] = []
    for path, sval in flatten_strings(event):
        if _boundary_match_in_text(sval, norm, ioc_type):
            paths.append(path)
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p not in seen:
            out.append(p)
            seen.add(p)
    return out


def _resolve_ref_value(canonical_payload: dict, ref: str) -> tuple[bool, Any]:
    ref_str = str(ref or "").strip()
    if not ref_str:
        return False, None
    rel = ref_str[6:] if ref_str.startswith("event.") else ref_str
    primary = canonical_payload.get("primary_event")
    if isinstance(primary, dict):
        val = get_by_path(primary, rel)
        if val is not None:
            return True, val
    val = get_by_path(canonical_payload, ref_str)
    if val is not None:
        return True, val
    val = get_by_path(canonical_payload, rel)
    if val is not None:
        return True, val
    for ev in canonical_payload.get("events") or []:
        if isinstance(ev, dict):
            ev_val = get_by_path(ev, rel)
            if ev_val is not None:
                return True, ev_val
    return False, None


def verify_ioc(ioc: dict, canonical_payload: dict) -> dict:
    ioc_type = ioc.get("type", "other")
    raw_value = str(ioc.get("value", "")).strip()
    norm = normalize_ioc(ioc_type, raw_value)
    valid, reason = validate_ioc(ioc_type, norm)
    evidence_refs = list(ioc.get("evidence_refs") or [])

    matched_paths: list[str] = []
    for ev in canonical_payload.get("events", []):
        matched_paths.extend(find_value_in_event(ev, norm, ioc_type))
    if not matched_paths:
        matched_paths.extend(find_value_in_event(canonical_payload, norm, ioc_type))
    # de-dupe preserve order
    matched_paths = list(dict.fromkeys(matched_paths))

    resolved_refs: list[str] = []
    unresolved_refs: list[str] = []
    ref_value_matched = False
    role_mismatch = False

    if evidence_refs:
        for r in evidence_refs:
            found, val = _resolve_ref_value(canonical_payload, r)
            if found:
                resolved_refs.append(r)
                flat_vals = [str(val)] if not isinstance(val, (dict, list)) else [sv for _, sv in flatten_strings(val)]
                if any(_boundary_match_in_text(sv, norm, ioc_type) for sv in flat_vals):
                    ref_value_matched = True
                else:
                    role_mismatch = True
            else:
                unresolved_refs.append(r)

    if not valid:
        status = "malformed"
    elif not matched_paths:
        status = "unsupported"
    elif evidence_refs and resolved_refs and not ref_value_matched and role_mismatch:
        status = "contradicted"
        reason = "evidence_ref_role_mismatch"
    elif evidence_refs and unresolved_refs and not resolved_refs:
        status = "unsupported"
        reason = "fabricated_evidence_ref"
    else:
        status = "supported"

    return {
        "ioc_type": ioc_type,
        "value": raw_value,
        "normalized": norm,
        "valid": valid,
        "validation_reason": reason,
        "status": status,
        "matched_paths": matched_paths[:10],
        "reported_evidence_refs": evidence_refs,
        "resolved_evidence_refs": resolved_refs[:10],
        "unresolved_evidence_refs": unresolved_refs[:10],
        "role_mismatch": role_mismatch if (evidence_refs and resolved_refs and not ref_value_matched) else False,
    }


def extract_inline_iocs_from_text(text: str) -> list[dict[str, str]]:
    """Extract inline IOCs (IPv4/IPv6, CVEs, hashes, URLs, domains, ATT&CK IDs) from free text."""
    if not text:
        return []
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, raw_val: str) -> None:
        norm = normalize_ioc(ioc_type, raw_val)
        key = (ioc_type, norm)
        if norm and key not in seen:
            seen.add(key)
            found.append({"type": ioc_type, "value": raw_val, "normalized": norm})

    for m in IOC_PATTERNS["url"].finditer(text):
        _add("url", m.group(0).rstrip(").,;"))
    for m in IOC_PATTERNS["ipv4"].finditer(text):
        _add("ipv4", m.group(0))
    for m in _IPV6_CANDIDATE_RE.finditer(text):
        cand = _try_canonical_ipv6(m.group(0))
        if cand is not None:
            _add("ipv6", m.group(0).strip("[]"))
    for m in IOC_PATTERNS["cve"].finditer(text):
        _add("cve", m.group(0))
    for m in IOC_PATTERNS["sha256"].finditer(text):
        _add("sha256", m.group(0))
    for m in IOC_PATTERNS["sha1"].finditer(text):
        val = m.group(0)
        if not any(val.lower() in s_val for s_type, s_val in seen if s_type == "sha256"):
            _add("sha1", val)
    for m in IOC_PATTERNS["md5"].finditer(text):
        val = m.group(0)
        if not any(val.lower() in s_val for s_type, s_val in seen if s_type in ("sha256", "sha1")):
            _add("md5", val)
    for m in IOC_PATTERNS["domain"].finditer(text):
        val = m.group(0)
        tld = val.rsplit(".", 1)[-1].lower()
        if tld in _NON_DOMAIN_FILE_EXTS:
            continue
        if IOC_PATTERNS["ipv4"].fullmatch(val):
            continue
        # Skip domains already captured as URL hostnames
        if any(val.lower() in s_val for s_type, s_val in seen if s_type == "url"):
            continue
        _add("domain", val)
    for m in IOC_PATTERNS["attack_id"].finditer(text):
        _add("attack_id", m.group(0).upper())

    return found


def extract_inline_iocs_from_report(report: dict) -> list[dict[str, str]]:
    """Extract inline IOCs and ATT&CK IDs mentioned in incident_summary and claims[]."""
    items: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    summary = str(report.get("incident_summary") or "")
    for item in extract_inline_iocs_from_text(summary):
        key = (item["type"], item["normalized"])
        if key not in seen:
            seen.add(key)
            items.append({**item, "source_field": "report.incident_summary"})

    for idx, claim in enumerate(report.get("claims", []) or []):
        ctext = str(claim.get("text") or "")
        for item in extract_inline_iocs_from_text(ctext):
            key = (item["type"], item["normalized"])
            if key not in seen:
                seen.add(key)
                items.append({**item, "source_field": f"report.claims[{idx}].text"})

    return items
