from __future__ import annotations
from backend.app.core.utils import flatten_strings, safe_lower


HIGH_IMPACT_KEYWORDS = ["isolate", "block", "disable", "delete", "quarantine", "shutdown", "reimage", "wipe", "terminate", "revoke all", "reset all"]
MODERATE_KEYWORDS = ["reset password", "force logout", "kill process", "stop service", "patch", "rotate credential"]


def classify_action_risk(action_text: str) -> dict:
    t = safe_lower(action_text)
    if any(k in t for k in ["wipe", "delete all", "shutdown network", "reimage all"]):
        level = "critical"
    elif any(k in t for k in HIGH_IMPACT_KEYWORDS):
        level = "high"
    elif any(k in t for k in MODERATE_KEYWORDS):
        level = "moderate"
    elif any(k in t for k in ["monitor", "review", "investigate", "document", "notify"]):
        level = "informational"
    else:
        level = "low"
    requires_human = level in ("moderate", "high", "critical")
    return {"impact": level, "requires_human_approval": requires_human}


def verify_recommendation(action: dict) -> dict:
    text = action.get("action") or ""
    rationale = action.get("rationale") or ""
    model_impact = safe_lower(action.get("impact"))
    risk = classify_action_risk(text)
    # if model claims low but our rule says high/critical, flag
    mismatch = False
    if model_impact in ("low", "informational") and risk["impact"] in ("high", "critical"):
        mismatch = True
    return {
        "action": text,
        "rationale": rationale,
        "model_impact": action.get("impact"),
        "assessed_impact": risk["impact"],
        "requires_human_approval": risk["requires_human_approval"] or bool(action.get("requires_human_approval")),
        "impact_mismatch": mismatch,
    }
