from __future__ import annotations
from backend.app.core.utils import flatten_strings, safe_lower


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 0}


def infer_severity_from_event(canonical_payload: dict) -> dict:
    """Heuristic, explainable baseline. Not a universal policy."""
    text = "\n".join(f"{p}={v}".lower() for p, v in flatten_strings(canonical_payload))
    reasons = []
    score = 0
    if any(k in text for k in ["mimikatz", "lsass", "credential dump", "ransom", "encrypt"]):
        score += 3
        reasons.append("credential_dump_or_ransom_indicator")
    if any(k in text for k in ["powershell", "encodedcommand", "-enc", "frombase64string"]):
        score += 2
        reasons.append("suspicious_script_execution")
    if any(k in text for k in ["http://", "https://", "download", "beacon", "c2"]):
        score += 1
        reasons.append("network_c2_or_download_indicator")
    if any(k in text for k in ["failed login", "brute force", "multiple failures"]):
        score += 1
        reasons.append("authentication_abuse_indicator")
    if any(k in text for k in ["exfil", "upload"]):
        score += 2
        reasons.append("possible_exfiltration")

    if score >= 5:
        sev = "critical"
    elif score >= 3:
        sev = "high"
    elif score >= 2:
        sev = "medium"
    elif score >= 1:
        sev = "low"
    else:
        sev = "unknown"
    return {"inferred_severity": sev, "reasons": reasons, "policy": "heuristic_v1"}


def verify_severity(model_severity: str, canonical_payload: dict) -> dict:
    inferred = infer_severity_from_event(canonical_payload)
    model = safe_lower(model_severity) or "unknown"
    inf = inferred["inferred_severity"]
    if model == "unknown" or inf == "unknown":
        status = "not_assessable"
        mismatch = False
    else:
        diff = abs(SEVERITY_ORDER.get(model, 0) - SEVERITY_ORDER.get(inf, 0))
        mismatch = diff >= 2
        status = "contradicted" if mismatch else "supported"
    return {
        "model_severity": model,
        "inferred_severity": inf,
        "status": status,
        "mismatch": mismatch,
        "inference_reasons": inferred["reasons"],
        "policy": inferred["policy"],
        "note": "Severity check is heuristic unless gold label/policy is configured.",
    }
