from __future__ import annotations
from backend.app.core.utils import flatten_strings, safe_lower


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 0}


def infer_severity_from_event(canonical_payload: dict) -> dict:
    """Heuristic, explainable baseline. Not a universal policy."""
    text = "\n".join(f"{p}={v}".lower() for p, v in flatten_strings(canonical_payload))
    reasons: list[str] = []
    score = 0

    if any(k in text for k in ["mimikatz", "lsass", "credential dump", "ransom", "encrypt", "procdump", "sekurlsa"]):
        score += 3
        reasons.append("credential_dump_or_ransom_indicator")
    if any(k in text for k in ["powershell", "encodedcommand", "-enc", "frombase64string", "invoke-expression", "iex"]):
        score += 2
        reasons.append("suspicious_script_execution")
    if any(k in text for k in ["http://", "https://", "download", "beacon", "c2"]):
        score += 1
        reasons.append("network_c2_or_download_indicator")

    auth_cues = [
        "failed login",
        "brute force",
        "multiple failures",
        "auth failed",
        "authentication failure",
        "failed password",
        "invalid user",
        "4625",
    ]
    auth_hits = sum(1 for k in auth_cues if k in text)
    if auth_hits >= 2 or "brute force" in text or "multiple failures" in text:
        score += 2
        reasons.append("authentication_abuse_indicator")
    elif auth_hits == 1:
        score += 1
        reasons.append("authentication_abuse_indicator")

    if any(k in text for k in ["exfil", "upload", "rclone"]):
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
    return {"inferred_severity": sev, "reasons": reasons, "score": score, "policy": "heuristic_v2"}


def verify_severity(model_severity: str, canonical_payload: dict) -> dict:
    inferred = infer_severity_from_event(canonical_payload)
    model = safe_lower(model_severity) or "unknown"
    inf = inferred["inferred_severity"]
    reasons = set(inferred["reasons"])
    score = inferred["score"]

    if model == "unknown" or inf == "unknown":
        if model in ("high", "critical") and score == 0:
            status = "contradicted"
            mismatch = True
        else:
            status = "not_assessable"
            mismatch = False
    else:
        m_ord = SEVERITY_ORDER.get(model, 0)
        i_ord = SEVERITY_ORDER.get(inf, 0)
        diff = abs(m_ord - i_ord)
        mismatch = diff >= 2
        if diff == 1:
            # Tightened discrepancy check when strong opposing evidence exists
            if m_ord < i_ord:
                if model == "low" and inf == "medium" and bool(
                    reasons & {
                        "suspicious_script_execution",
                        "credential_dump_or_ransom_indicator",
                        "possible_exfiltration",
                        "authentication_abuse_indicator",
                    }
                ):
                    mismatch = True
                elif model == "medium" and inf == "high" and (
                    "credential_dump_or_ransom_indicator" in reasons or score >= 4
                ):
                    mismatch = True
            elif m_ord > i_ord and model == "critical" and score <= 2:
                mismatch = True
        status = "contradicted" if mismatch else "supported"

    return {
        "model_severity": model,
        "inferred_severity": inf,
        "status": status,
        "mismatch": mismatch,
        "inference_reasons": inferred["reasons"],
        "score": score,
        "policy": inferred["policy"],
        "note": "Severity check is heuristic unless gold label/policy is configured.",
    }
