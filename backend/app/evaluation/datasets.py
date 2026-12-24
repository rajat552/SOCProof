from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from backend.app.core.utils import sha256_text, stable_json

DEFAULT_BLIND_SAMPLE_PATH = (
    Path(__file__).resolve().parents[3] / "data" / "benchmarks" / "eval_blind_sample.jsonl"
)

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_HINGLISH_MARKERS = (
    "kripya",
    "suraksha",
    "sandigdha",
    "sandeh",
    "janch",
    "khatra",
    "nirdesh",
    "maamla",
    "pramanikaran",
    "vifal",
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_HOST_NUM_RE = re.compile(r"\b([a-zA-Z_-]+)-\d+\b")
_NUM_RE = re.compile(r"\b\d+\b")


def _detect_language(text: str, explicit_lang: str | None = None) -> str:
    if explicit_lang:
        lang = str(explicit_lang).strip().lower()
        if lang in ("en", "hi"):
            return lang
        if lang and lang not in ("unknown", "auto"):
            return lang
    lower = (text or "").lower()
    if _DEVANAGARI_RE.search(text or ""):
        return "hi"
    if any(marker in lower for marker in _HINGLISH_MARKERS):
        return "hi"
    if text and text.strip():
        return "en"
    return "other"


def _parse_blind_prompt(prompt: str, eval_id: str) -> dict[str, Any]:
    """Convert a blind eval prompt block into a structured SOC event dict."""
    text = (prompt or "").strip()
    if not text:
        return {"event_id": eval_id}

    lines = text.splitlines()
    if not lines or not lines[0].strip().startswith("###"):
        return {"event_id": eval_id, "message": text, "text": text}

    parsed: dict[str, Any] = {"event_id": eval_id}
    for line in lines[1:]:
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()
        if not key:
            continue
        if key == "raw_event":
            try:
                parsed["raw_event"] = json.loads(val)
            except Exception:
                parsed["raw_event"] = val
        elif key in ("src_port", "dst_port"):
            try:
                parsed[key] = int(val)
            except ValueError:
                parsed[key] = val
        elif key == "text":
            parsed["text"] = val
            parsed.setdefault("message", val)
        else:
            parsed[key] = val

    # Normalize common aliases for SOCProof canonicalization
    if "client_ip" in parsed and "src_ip" not in parsed:
        parsed["src_ip"] = parsed["client_ip"]
    if "request_uri" in parsed and "url" not in parsed:
        parsed["url"] = parsed["request_uri"]
    return parsed


def _normalize_skeleton(text: str) -> str:
    s = _TS_RE.sub("<TS>", text or "")
    s = _IP_RE.sub("<IP>", s)
    s = _HOST_NUM_RE.sub(r"\1-<N>", s)
    s = _NUM_RE.sub("<NUM>", s)
    return re.sub(r"\s+", " ", s).strip().lower()


def load_blind_eval_sample(
    limit: int = 30,
    path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Load `data/benchmarks/eval_blind_sample.jsonl` safely into SOCProof benchmark case dicts."""
    if limit is not None and limit <= 0:
        return []

    target_path = Path(path) if path is not None else DEFAULT_BLIND_SAMPLE_PATH
    if not target_path.exists():
        raise FileNotFoundError(f"Blind eval sample dataset not found at {target_path}")

    cases: list[dict[str, Any]] = []
    with target_path.open("r", encoding="utf-8-sig") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at line {line_no} in {target_path}: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"JSONL line {line_no} in {target_path} must be an object.")

            eval_id = str(row.get("eval_id") or f"BLIND-{line_no:03d}")
            split_origin = str(row.get("split_origin") or "unknown")
            prompt = str(row.get("prompt") or "")
            target = row.get("target") if isinstance(row.get("target"), dict) else {}

            disposition = str(target.get("disposition") or "unknown")
            severity = str(target.get("severity") or "unknown")
            tactics = list(target.get("mitre_tactic") or [])
            techniques = list(target.get("mitre_technique_ids") or [])
            indicators = list(target.get("evidence_indicators") or [])
            containment = str(target.get("recommended_containment") or "")
            needs_review = bool(target.get("needs_human_review", False))

            input_event = _parse_blind_prompt(prompt, eval_id)
            language = _detect_language(prompt, row.get("language"))
            provenance = "natural" if split_origin == "original_test_200" else "curated"
            if disposition in ("benign_positive", "false_positive"):
                case_kind = "clean_control"
            else:
                case_kind = "natural"

            summary_hint = (
                input_event.get("text")
                or input_event.get("message")
                or disposition
            )
            title = f"{eval_id}: {str(summary_hint)[:80]}"

            cases.append({
                "case_key": eval_id,
                "title": title,
                "category": split_origin,
                "provenance": provenance,
                "case_kind": case_kind,
                "language": language,
                "input_event": input_event,
                "injected_report": None,
                "expected": {
                    "disposition": disposition,
                    "severity": severity,
                    "mitre_tactic": tactics,
                    "mitre_technique_ids": techniques,
                    "evidence_indicators": indicators,
                    "recommended_containment": containment,
                    "needs_human_review": needs_review,
                    "should_flag": False,
                    "category": split_origin,
                    "provenance": provenance,
                },
                "metadata": {
                    "eval_id": eval_id,
                    "split_origin": split_origin,
                    "source_template_key": row.get("source_template_key"),
                    "sha256": row.get("sha256"),
                    "raw_prompt": prompt,
                },
                "notes": f"Blind eval sample {eval_id} ({split_origin})",
            })

            if limit is not None and len(cases) >= limit:
                break

    return cases


def inspect_dataset_quality(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit a benchmark/eval dataset for class balance, language, ATT&CK coverage, leakage, and template overlap."""
    if not isinstance(cases, list):
        raise ValueError("cases must be a list of case dicts.")

    total_rows = len(cases)
    disposition_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    language_counts: Counter[str] = Counter({"en": 0, "hi": 0, "other": 0})
    language_details: Counter[str] = Counter()
    technique_counts: Counter[str] = Counter()
    tactic_counts: Counter[str] = Counter()
    cases_with_techniques = 0

    hash_to_keys: dict[str, list[str]] = {}
    template_counts: Counter[str] = Counter()
    issues: list[dict[str, Any]] = []
    affected_rows: set[int] = set()

    for idx, row in enumerate(cases):
        if not isinstance(row, dict):
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": None, "issue": "row_not_dict"})
            disposition_counts["malformed"] += 1
            severity_counts["malformed"] += 1
            language_counts["other"] += 1
            continue

        meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
        case_key = row.get("case_key") or row.get("eval_id") or meta.get("eval_id")
        if not case_key:
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": None, "issue": "missing_case_key"})
            case_key_str = f"row-{idx}"
        else:
            case_key_str = str(case_key)

        has_input_event = "input_event" in row and row.get("input_event") is not None
        has_prompt = isinstance(row.get("prompt"), str) and bool(row.get("prompt", "").strip())

        if has_input_event and not isinstance(row.get("input_event"), dict):
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": case_key_str, "issue": "malformed_input_event"})
        elif not has_input_event and not has_prompt:
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": case_key_str, "issue": "missing_input_event_and_prompt"})
        elif has_input_event and not row.get("input_event"):
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": case_key_str, "issue": "empty_input_event"})

        expected = row.get("expected")
        target = row.get("target")
        label_obj: dict[str, Any] | None = None
        if isinstance(expected, dict):
            label_obj = expected
        elif isinstance(target, dict):
            label_obj = target
        else:
            affected_rows.add(idx)
            issues.append({"row_index": idx, "case_key": case_key_str, "issue": "missing_expected_or_target"})

        if label_obj is not None:
            disp = str(label_obj.get("disposition") or "").strip()
            sev = str(label_obj.get("severity") or "").strip()
            if not disp:
                disposition_counts["missing"] += 1
                if "should_flag" not in label_obj:
                    affected_rows.add(idx)
                    issues.append({"row_index": idx, "case_key": case_key_str, "issue": "missing_disposition"})
            else:
                disposition_counts[disp] += 1

            if not sev:
                severity_counts["missing"] += 1
            else:
                severity_counts[sev] += 1

            techs = label_obj.get("mitre_technique_ids") or label_obj.get("attack_techniques") or []
            if isinstance(techs, list):
                cleaned_techs = [str(t).strip().upper() for t in techs if str(t).strip()]
                if cleaned_techs:
                    cases_with_techniques += 1
                for tid in cleaned_techs:
                    technique_counts[tid] += 1
            tactics = label_obj.get("mitre_tactic") or []
            if isinstance(tactics, list):
                for tac in tactics:
                    t_str = str(tac).strip()
                    if t_str and t_str.lower() != "none":
                        tactic_counts[t_str] += 1
        else:
            disposition_counts["missing"] += 1
            severity_counts["missing"] += 1

        # Language inspection
        input_blob = (
            row.get("prompt")
            or meta.get("raw_prompt")
            or (stable_json(row.get("input_event")) if isinstance(row.get("input_event"), dict) else "")
        )
        lang = _detect_language(str(input_blob), row.get("language"))
        language_details[lang] += 1
        if lang == "en":
            language_counts["en"] += 1
        elif lang == "hi":
            language_counts["hi"] += 1
        else:
            language_counts["other"] += 1

        # Input hash for duplicate / leakage detection
        if isinstance(row.get("input_event"), dict) and row.get("input_event"):
            ev_for_hash = dict(row["input_event"])
            ev_for_hash.pop("event_id", None)
            content_hash = sha256_text(stable_json(ev_for_hash))
        elif has_prompt:
            content_hash = sha256_text(str(row.get("prompt")).strip())
        elif row.get("sha256") or meta.get("sha256"):
            content_hash = str(row.get("sha256") or meta.get("sha256"))
        else:
            content_hash = f"row-empty-{idx}"
        hash_to_keys.setdefault(content_hash, []).append(case_key_str)

        # Template overlap check
        tmpl_key = (
            row.get("source_template_key")
            or meta.get("source_template_key")
            or (label_obj.get("source_template_key") if label_obj else None)
        )
        if tmpl_key:
            template_id = f"tmpl:{tmpl_key}"
        else:
            template_id = f"skel:{sha256_text(_normalize_skeleton(str(input_blob)))[:16]}"
        template_counts[template_id] += 1

    duplicate_groups = [
        {"hash": h, "count": len(keys), "case_keys": keys}
        for h, keys in hash_to_keys.items()
        if len(keys) > 1
    ]
    duplicate_count = sum(g["count"] - 1 for g in duplicate_groups)

    unique_templates = len(template_counts)
    template_overlap_rate = (
        round((total_rows - unique_templates) / total_rows, 4) if total_rows > 0 else 0.0
    )
    duplicate_template_clusters = [
        {"template_id": tid, "count": cnt}
        for tid, cnt in template_counts.items()
        if cnt > 1
    ]

    warnings: list[str] = []
    if total_rows == 0:
        warnings.append("Dataset is empty.")
    if duplicate_count > 0:
        warnings.append(f"Leakage risk: {duplicate_count} duplicate input hash(es) detected.")
    if len(affected_rows) > 0:
        warnings.append(f"{len(affected_rows)} row(s) have missing or malformed fields.")
    if template_overlap_rate > 0.3:
        warnings.append(f"High template overlap rate ({template_overlap_rate:.1%}).")
    if total_rows > 0 and language_counts["hi"] == 0:
        warnings.append("No Hindi/Hinglish (hi) subgroup cases present; multilingual parity untested.")

    if total_rows == 0 or len(affected_rows) > max(1, total_rows // 4):
        quality_status = "FAIL"
    elif duplicate_count > 0 or len(affected_rows) > 0 or template_overlap_rate > 0.5:
        quality_status = "WARN"
    else:
        quality_status = "PASS"

    return {
        "total_rows": total_rows,
        "quality_status": quality_status,
        "disposition_distribution": dict(sorted(disposition_counts.items())),
        "severity_distribution": dict(sorted(severity_counts.items())),
        "language_distribution": dict(language_counts),
        "language_details": dict(sorted(language_details.items())),
        "attack_technique_coverage": {
            "unique_techniques": len(technique_counts),
            "technique_ids": sorted(technique_counts.keys()),
            "technique_counts": dict(sorted(technique_counts.items())),
            "tactic_counts": dict(sorted(tactic_counts.items())),
            "cases_with_techniques": cases_with_techniques,
            "cases_without_techniques": total_rows - cases_with_techniques,
        },
        "duplicate_input_hashes": {
            "duplicate_count": duplicate_count,
            "unique_input_hashes": len(hash_to_keys),
            "leakage_detected": duplicate_count > 0,
            "duplicate_groups": duplicate_groups,
        },
        "missing_or_malformed": {
            "issue_count": len(issues),
            "affected_rows": len(affected_rows),
            "issues": issues[:100],
        },
        "template_overlap_rate": template_overlap_rate,
        "template_summary": {
            "unique_templates": unique_templates,
            "duplicate_template_clusters": duplicate_template_clusters,
        },
        "warnings": warnings,
    }
