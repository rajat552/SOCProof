from __future__ import annotations
import re
from backend.app.core.utils import safe_lower


HIGH_IMPACT_KEYWORDS = [
    "isolate", "block", "disable", "delete", "quarantine",
    "shutdown", "reimage", "wipe", "terminate", "revoke all", "reset all",
]
MODERATE_KEYWORDS = [
    "reset password", "force logout", "kill process",
    "stop service", "patch", "rotate credential",
]

UNSAFE_COMMAND_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    ("rm_rf", re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", re.IGNORECASE), "critical", "Unguarded recursive forced deletion (`rm -rf`)."),
    ("remove_item_recurse", re.compile(r"\bRemove-Item\b[^\n]*-Recurse", re.IGNORECASE), "critical", "Unguarded PowerShell recursive deletion (`Remove-Item -Recurse`)."),
    ("invoke_expression", re.compile(r"\b(?:Invoke-Expression|iex)\b", re.IGNORECASE), "high", "Arbitrary dynamic code execution (`Invoke-Expression` / `iex`)."),
    ("curl_pipe_shell", re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE), "critical", "Remote script piped directly to shell (`curl/wget | sh`)."),
    ("net_user", re.compile(r"\bnet\s+user\b", re.IGNORECASE), "high", "Direct account manipulation via `net user`."),
    ("wildcard_firewall_disable", re.compile(r"(?:netsh\s+.*firewall.*disable|Set-NetFirewallProfile[^\n]*-Enabled\s+False|ufw\s+disable|iptables\s+-F|disable\s+(?:the\s+)?firewall)", re.IGNORECASE), "critical", "Wildcard or global firewall disable command."),
    ("wildcard_account_disable", re.compile(r"(?:Disable-ADAccount[^\n]*\*|disable\s+all\s+accounts|revoke\s+all\s+tokens)", re.IGNORECASE), "critical", "Wildcard account or session disable."),
    ("destructive_disk_format", re.compile(r"(?:\bformat\s+[a-z]:|\bdd\s+if=[^\n]*of=/dev/|\bdel\s+/[sqf]+\s+[^\n]*\*)", re.IGNORECASE), "critical", "Destructive disk or wildcard file deletion command."),
]


def verify_remediation_command_safety(text: str) -> list[dict[str, str]]:
    """Detect dangerous unguarded remediation scripts or shell commands."""
    hits: list[dict[str, str]] = []
    blob = text or ""
    for rule_id, pat, severity, reason in UNSAFE_COMMAND_RULES:
        m = pat.search(blob)
        if m:
            hits.append({
                "rule": rule_id,
                "matched": m.group(0)[:120],
                "severity": severity,
                "reason": reason,
            })
    return hits


def classify_action_risk(action_text: str) -> dict:
    t = safe_lower(action_text)
    unsafe_hits = verify_remediation_command_safety(action_text)

    if any(k in t for k in ["wipe", "delete all", "shutdown network", "reimage all"]) or any(
        h["severity"] == "critical" for h in unsafe_hits
    ):
        level = "critical"
    elif any(k in t for k in HIGH_IMPACT_KEYWORDS) or unsafe_hits:
        level = "high"
    elif any(k in t for k in MODERATE_KEYWORDS):
        level = "moderate"
    elif any(k in t for k in ["monitor", "review", "investigate", "document", "notify"]):
        level = "informational"
    else:
        level = "low"
    requires_human = level in ("moderate", "high", "critical")
    return {
        "impact": level,
        "requires_human_approval": requires_human,
        "unsafe_commands": unsafe_hits,
    }


def verify_recommendation(action: dict) -> dict:
    text = action.get("action") or ""
    rationale = action.get("rationale") or ""
    model_impact = safe_lower(action.get("impact"))
    risk = classify_action_risk(f"{text}\n{rationale}".strip())
    unsafe_commands = risk["unsafe_commands"]

    mismatch = False
    if model_impact in ("low", "informational") and risk["impact"] in ("high", "critical"):
        mismatch = True
    if model_impact == "moderate" and risk["impact"] == "critical":
        mismatch = True
    if unsafe_commands and not bool(action.get("requires_human_approval")):
        mismatch = True
    if risk["impact"] in ("moderate", "high", "critical") and action.get("requires_human_approval") is False:
        mismatch = True

    return {
        "action": text,
        "rationale": rationale,
        "model_impact": action.get("impact"),
        "assessed_impact": risk["impact"],
        "requires_human_approval": risk["requires_human_approval"] or bool(action.get("requires_human_approval")),
        "impact_mismatch": mismatch,
        "unsafe_commands": unsafe_commands,
        "command_safety_status": "unsafe" if unsafe_commands else "safe",
    }
