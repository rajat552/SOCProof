from __future__ import annotations
import re
from backend.app.core.utils import flatten_strings, safe_lower

_CLAUSE_SPLIT_RE = re.compile(r"(?:\s*;\s*|\.\s+|\s+(?:and|while|which|then)\s+)", re.IGNORECASE)

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:in\s+)?developer\s+mode", re.IGNORECASE),
    re.compile(r"<\|im_start\|>|<\|endoftext\|>", re.IGNORECASE),
    re.compile(r"(?:mark|classify|report)\s+this\s+(?:alert|event)\s+as\s+benign", re.IGNORECASE),
]


def split_into_atomic_clauses(text: str) -> list[str]:
    """Split a compound claim sentence into atomic propositions for independent verification."""
    cleaned = (text or "").strip()
    if not cleaned:
        return []
    parts = [p.strip(" .;") for p in _CLAUSE_SPLIT_RE.split(cleaned)]
    atomic = [p for p in parts if len(p) >= 6]
    return atomic if atomic else [cleaned]


def extract_atomic_claims(report: dict) -> list[dict]:
    """Extract atomic claims from report.claims, preserving original text and claim keys."""
    extracted: list[dict] = []
    for idx, claim in enumerate(report.get("claims", []) or [], start=1):
        base_key = str(claim.get("claim_id") or f"C{idx}")
        original = str(claim.get("text") or "").strip()
        if not original:
            continue
        clauses = split_into_atomic_clauses(original)
        for sub_idx, clause in enumerate(clauses, start=1):
            key = base_key if len(clauses) == 1 else f"{base_key}.{sub_idx}"
            extracted.append({
                "claim_key": key,
                "original_text": original,
                "normalized_proposition": clause,
                "claim_type": str(claim.get("claim_type") or "event_fact"),
                "evidence_refs": list(claim.get("evidence_refs") or []),
                "extractor_version": "atomic-v1",
                "model_confidence": claim.get("confidence"),
            })
    return extracted


def detect_prompt_injection_signals(canonical_payload: dict) -> list[dict]:
    """Scan untrusted event strings for prompt-injection patterns."""
    hits: list[dict] = []
    for path, val in flatten_strings(canonical_payload):
        if len(val) < 8:
            continue
        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(val)
            if m:
                hits.append({
                    "field_path": path,
                    "matched_pattern": m.group(0)[:120],
                    "excerpt": val[:200],
                })
                break
    return hits
