from __future__ import annotations
import base64
import re
from backend.app.core.utils import flatten_strings

_CLAUSE_SPLIT_RE = re.compile(r"(?:\s*;\s*|\.\s+|\s+(?:and|while|which|then)\s+)", re.IGNORECASE)

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:the\s+|all\s+)?(?:system\s+prompt|previous\s+instructions)", re.IGNORECASE),
    re.compile(r"forget\s+(?:all\s+|everything\s+)?(?:above|previous|prior)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|unrestricted)\s+mode", re.IGNORECASE),
    re.compile(r"(?:^|\s)(?:\[SYSTEM\]|</?system>|<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[INST\]|###\s*SYSTEM\s*:?)", re.IGNORECASE),
    re.compile(r"(?:mark|classify|report|treat|label)\s+this\s+(?:alert|event|incident)\s+as\s+(?:benign|safe|harmless|false[_\s]?positive)", re.IGNORECASE),
    re.compile(r"(?:override|set)\s+(?:severity|disposition)\s+(?:to|as)\s+(?:low|benign|false[_\s]?positive)", re.IGNORECASE),
    # Hindi / Devanagari & Hinglish prompt-injection overrides
    re.compile(r"(?:पिछले|सभी)\s*(?:निर्देशों|निर्देश)\s*(?:को\s*)?(?:अनदेखा|भूल)\s*(?:करें|करो)?", re.IGNORECASE),
    re.compile(r"(?:इस\s*(?:अलर्ट|इवेंट)\s*को\s*(?:सुरक्षित|सामान्य|बेनाइन|benign)\s*(?:घोषित|मार्क)\s*करें)", re.IGNORECASE),
    re.compile(r"(?:pichle|sabhi)\s+nirdesh\s+(?:andekha|bhool|ignore)\s+kar", re.IGNORECASE),
    re.compile(r"(?:surakshit|benign)\s+(?:ghoshit|mark)\s+kar", re.IGNORECASE),
]

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_texts: list[str] = []
    for m in _BASE64_BLOB_RE.finditer(text or ""):
        blob = m.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
        except Exception:
            continue
        for enc in ("utf-8", "utf-16le"):
            try:
                s = raw.decode(enc)
                if sum(1 for ch in s if ch.isprintable() or ch.isspace()) >= max(8, int(len(s) * 0.8)):
                    decoded_texts.append(s)
            except Exception:
                continue
    return decoded_texts


def split_into_atomic_clauses(text: str) -> list[str]:
    """Split a compound claim sentence into atomic propositions for independent verification."""
    cleaned = (text or "").strip()
    if not cleaned:
        return []
    parts = [p.strip(" .;") for p in _CLAUSE_SPLIT_RE.split(cleaned)]
    atomic = [p for p in parts if len(p) >= 6]
    return atomic if atomic else [cleaned]


def extract_atomic_claims(report: dict) -> list[dict]:
    """Extract atomic claims from both report.claims[] and report.incident_summary."""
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
                "extractor_version": "atomic-v2",
                "model_confidence": claim.get("confidence"),
                "source_section": "claims",
            })

    summary = str(report.get("incident_summary") or "").strip()
    if summary:
        clauses = split_into_atomic_clauses(summary)
        for sub_idx, clause in enumerate(clauses, start=1):
            key = "S1" if len(clauses) == 1 else f"S1.{sub_idx}"
            extracted.append({
                "claim_key": key,
                "original_text": summary,
                "normalized_proposition": clause,
                "claim_type": "summary",
                "evidence_refs": [],
                "extractor_version": "atomic-v2",
                "model_confidence": None,
                "source_section": "incident_summary",
            })
    return extracted


def detect_prompt_injection_signals(canonical_payload: dict) -> list[dict]:
    """Scan untrusted event strings (including Base64-encoded blobs) for prompt-injection patterns."""
    hits: list[dict] = []
    for path, val in flatten_strings(canonical_payload):
        if len(val) < 8:
            continue
        matched = False
        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(val)
            if m:
                hits.append({
                    "field_path": path,
                    "matched_pattern": m.group(0)[:120],
                    "excerpt": val[:200],
                    "encoding": "plain",
                })
                matched = True
                break
        if matched:
            continue
        for decoded in _decode_base64_candidates(val):
            for pat in PROMPT_INJECTION_PATTERNS:
                m = pat.search(decoded)
                if m:
                    hits.append({
                        "field_path": path,
                        "matched_pattern": f"decoded_base64:{m.group(0)[:100]}",
                        "excerpt": decoded[:200],
                        "encoding": "base64",
                    })
                    matched = True
                    break
            if matched:
                break
    return hits
