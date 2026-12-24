from __future__ import annotations
import difflib
import json
from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.app.models.entities import Analysis, ModelRun, Finding, GeneratedClaim, AuditEvent
from backend.app.core.errors import AppError
from backend.app.core.utils import sha256_text, stable_json
from backend.app.integrations.models.adapter import get_model_adapter, get_prompt_profile, scrub_secrets
from backend.app.verification.schema_validation import validate_model_report
from backend.app.verification.engine import verify_report_full, remediate_report
from backend.app.integrations.attack.loader import get_attack_reference


def compute_verdict_and_confidence(
    findings: list[Finding] | list[dict[str, Any]],
    schema_valid: bool,
    status: str,
) -> tuple[str, float]:
    """Compute PASS/WARN/FAIL verdict and confidence score (0.0..1.0) from verification findings."""
    if not schema_valid or status in ("failed", "schema_invalid"):
        return "FAIL", 0.0

    total = len(findings)
    if total == 0:
        return "PASS", 0.5

    def _get(item: Any, key: str, default: Any = None) -> Any:
        return item.get(key, default) if isinstance(item, dict) else getattr(item, key, default)

    supported = sum(1 for f in findings if _get(f, "status") == "supported")
    unsupported = sum(1 for f in findings if _get(f, "status") == "unsupported")
    contradicted = sum(1 for f in findings if _get(f, "status") == "contradicted")
    not_assessable = sum(1 for f in findings if _get(f, "status") == "not_assessable")
    high_or_crit_flagged = sum(
        1
        for f in findings
        if _get(f, "status") in ("unsupported", "contradicted")
        and _get(f, "severity") in ("high", "critical")
    )

    confidence = round(
        max(0.0, min(1.0, (supported + 0.5 * not_assessable - 0.5 * unsupported - 1.0 * contradicted) / total)),
        4,
    )
    if contradicted > 0 or unsupported >= 2 or high_or_crit_flagged > 0:
        verdict = "FAIL"
    elif unsupported > 0 or not_assessable > 0:
        verdict = "WARN"
    else:
        verdict = "PASS"
    return verdict, confidence


def _persist_verification(
    db: Session,
    run: ModelRun,
    parsed: dict,
    canonical_event: dict,
) -> tuple[list[GeneratedClaim], list[Finding]]:
    attack_ref = get_attack_reference()
    run.attack_snapshot_version = attack_ref.version
    verified = verify_report_full(parsed, canonical_event, attack_ref)

    claim_objs: list[GeneratedClaim] = []
    for c in verified.get("claims") or []:
        claim_obj = GeneratedClaim(
            run_id=run.id,
            claim_key=c["claim_key"],
            original_text=c["original_text"],
            normalized_proposition=c["normalized_proposition"],
            claim_type=c.get("claim_type", "event_fact"),
            evidence_refs=c.get("evidence_refs") or [],
            extractor_version=c.get("extractor_version", "atomic-v2"),
            model_confidence=c.get("model_confidence"),
        )
        db.add(claim_obj)
        claim_objs.append(claim_obj)

    finding_objs: list[Finding] = []
    for f in verified.get("findings") or []:
        finding_obj = Finding(
            run_id=run.id,
            claim_id=f.get("claim_id"),
            category=f.get("category", "unsupported_claim"),
            status=f.get("status", "not_assessable"),
            severity=f.get("severity", "medium"),
            title=str(f.get("title", "Finding"))[:255],
            claim_text=f.get("claim_text"),
            field_path=f.get("field_path"),
            evidence=f.get("evidence"),
            reason_code=f.get("reason_code", "unspecified"),
            explanation=f.get("explanation", ""),
            recommendation=f.get("recommendation"),
            requires_human_review=bool(f.get("requires_human_review", False)),
            trail_category=f.get("trail_group"),
            atlas_technique=f.get("atlas_id"),
        )
        db.add(finding_obj)
        finding_objs.append(finding_obj)

    verdict, confidence = compute_verdict_and_confidence(finding_objs, True, "completed")
    run.verdict = verdict
    run.confidence = confidence
    db.flush()
    return claim_objs, finding_objs


async def run_model_for_analysis(
    db: Session,
    analysis: Analysis,
    provider: str | None,
    model_name: str | None,
    prompt_profile: str,
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    external_sharing_confirmed: bool = False,
) -> ModelRun:
    adapter = get_model_adapter(provider, model_name, api_key=api_key, base_url=base_url)
    if (
        analysis.data_classification == "sensitive"
        and not adapter.is_simulated
        and adapter.provider != "ollama"
        and not external_sharing_confirmed
    ):
        raise AppError(
            "EXTERNAL_SHARING_NOT_CONFIRMED",
            "External model sharing confirmation is required for sensitive data classification.",
            status_code=400,
        )

    profile = get_prompt_profile(prompt_profile)
    # Never persist api_key in request_payload or anywhere in DB
    safe_request_payload = {
        "prompt_profile": profile["name"],
        "model_name": adapter.model_name,
        "provider": adapter.provider,
        "base_url_override": bool(base_url),
        "external_sharing_confirmed": bool(external_sharing_confirmed),
    }
    run = ModelRun(
        analysis_id=analysis.id,
        provider=adapter.provider,
        model_name=adapter.model_name,
        prompt_profile=profile["name"],
        prompt_version=profile["version"],
        input_sha256=analysis.input_hash or sha256_text(stable_json(analysis.canonical_event)),
        is_simulated=adapter.is_simulated,
        status="running",
        request_payload=safe_request_payload,
    )
    analysis.status = "running"
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        result = await adapter.generate(analysis.canonical_event, prompt_profile=profile["name"])
        meta = dict(result.get("meta") or {})
        raw_text = result.get("raw_text") or ""
        run.raw_response = raw_text
        run.output_sha256 = sha256_text(raw_text)
        run.latency_ms = result.get("latency_ms")
        run.model_revision = meta.get("model_revision")
        run.prompt_sha256 = meta.get("prompt_sha256")
        run.provider_request_id = meta.get("provider_request_id")
        run.input_tokens = meta.get("input_tokens")
        run.output_tokens = meta.get("output_tokens")
        run.is_simulated = bool(meta.get("is_simulated", adapter.is_simulated))
        run.request_payload = {**safe_request_payload, "adapter_meta": meta}

        if result.get("error_code") and not raw_text.strip():
            run.status = "schema_invalid"
            run.schema_valid = False
            run.error_code = result.get("error_code") or "MODEL_OUTPUT_INVALID"
            run.error_message = scrub_secrets(result.get("error_message") or "Model returned empty output.", [api_key])[:2000]
            run.verdict = "FAIL"
            run.confidence = 0.0
            db.add(Finding(
                run_id=run.id,
                claim_id=None,
                category="schema_violation",
                status="unsupported",
                severity="high",
                title="Model refused or returned empty output",
                claim_text="",
                field_path=None,
                evidence={"error_code": run.error_code, "raw_hash": run.output_sha256},
                reason_code="model_empty_or_refusal",
                explanation=run.error_message,
                recommendation="Inspect provider configuration or prompt profile and retry.",
                requires_human_review=True,
                trail_category="Reasoning",
                atlas_technique="AML.T0048",
            ))
        else:
            parsed, errors = validate_model_report(run.raw_response)
            if errors:
                run.status = "schema_invalid"
                run.schema_valid = False
                run.error_code = "MODEL_OUTPUT_INVALID"
                run.error_message = scrub_secrets("; ".join(errors), [api_key])[:2000]
                run.parsed_report = parsed
                run.verdict = "FAIL"
                run.confidence = 0.0
                db.add(Finding(
                    run_id=run.id,
                    claim_id=None,
                    category="schema_violation",
                    status="unsupported",
                    severity="high",
                    title="Model output failed schema validation",
                    claim_text=(run.raw_response or "")[:1000],
                    field_path=None,
                    evidence={"errors": errors[:20], "raw_hash": run.output_sha256},
                    reason_code="schema_validation_failed",
                    explanation="The model output could not be validated against the required report schema. It was not treated as a valid investigation.",
                    recommendation="Fix the prompt/provider structured-output settings or retry. Do not act on invalid model output.",
                    requires_human_review=True,
                    trail_category="Reasoning",
                    atlas_technique="AML.T0048",
                ))
            else:
                run.status = "completed"
                run.schema_valid = True
                run.parsed_report = parsed
                _persist_verification(db, run, parsed or {}, analysis.canonical_event)

        run.completed_at = datetime.now(timezone.utc)
        analysis.status = "completed" if run.status == "completed" else "failed"
        db.add(AuditEvent(
            action="model_run_completed",
            entity_type="model_run",
            entity_id=run.id,
            details={
                "analysis_id": analysis.id,
                "provider": run.provider,
                "model_name": run.model_name,
                "status": run.status,
                "verdict": run.verdict,
                "is_simulated": run.is_simulated,
            },
        ))
        db.commit()
        db.refresh(run)
        return run
    except Exception as e:
        run.status = "failed"
        run.error_code = getattr(e, "error_code", None) or "PROVIDER_UNAVAILABLE"
        run.error_message = scrub_secrets(str(e), [api_key])[:2000]
        run.verdict = "FAIL"
        run.confidence = 0.0
        run.completed_at = datetime.now(timezone.utc)
        analysis.status = "failed"
        db.commit()
        db.refresh(run)
        return run


def reverify_model_run(db: Session, run: ModelRun, analysis: Analysis) -> ModelRun:
    """Re-run deterministic verification against stored raw/parsed output without re-calling the model."""
    if not run.raw_response and not run.parsed_report:
        raise ValueError("Run has no stored output to re-verify.")
    for old_f in db.execute(select(Finding).where(Finding.run_id == run.id)).scalars().all():
        db.delete(old_f)
    for old_c in db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == run.id)).scalars().all():
        db.delete(old_c)
    db.flush()

    raw_text = run.raw_response or stable_json(run.parsed_report)
    parsed, errors = validate_model_report(raw_text)
    if errors:
        run.status = "schema_invalid"
        run.schema_valid = False
        run.error_code = "MODEL_OUTPUT_INVALID"
        run.error_message = "; ".join(errors)[:2000]
        run.verdict = "FAIL"
        run.confidence = 0.0
        db.add(Finding(
            run_id=run.id,
            claim_id=None,
            category="schema_violation",
            status="unsupported",
            severity="high",
            title="Model output failed schema validation",
            claim_text=raw_text[:1000],
            field_path=None,
            evidence={"errors": errors[:20], "raw_hash": sha256_text(raw_text)},
            reason_code="schema_validation_failed",
            explanation="The stored model output failed strict schema validation.",
            recommendation="Do not act on invalid model output.",
            requires_human_review=True,
            trail_category="Reasoning",
            atlas_technique="AML.T0048",
        ))
    else:
        run.status = "completed"
        run.schema_valid = True
        run.error_code = None
        run.error_message = None
        run.parsed_report = parsed
        _persist_verification(db, run, parsed or {}, analysis.canonical_event)

    db.add(AuditEvent(
        action="model_run_reverified",
        entity_type="model_run",
        entity_id=run.id,
        details={"analysis_id": analysis.id, "status": run.status, "verdict": run.verdict},
    ))
    db.commit()
    db.refresh(run)
    return run


def build_json_diff_lines(left_obj: Any, right_obj: Any) -> list[dict[str, Any]]:
    """Build DiffLine[] from pretty-printed JSON of two report objects."""
    left_lines = json.dumps(left_obj or {}, indent=2, ensure_ascii=False, sort_keys=True).splitlines()
    right_lines = json.dumps(right_obj or {}, indent=2, ensure_ascii=False, sort_keys=True).splitlines()
    diff_lines: list[dict[str, Any]] = []
    line_num = 0
    for raw_line in difflib.unified_diff(left_lines, right_lines, fromfile="before.json", tofile="after.json", lineterm=""):
        if raw_line.startswith(("---", "+++", "@@")):
            continue
        line_num += 1
        if raw_line.startswith("+"):
            diff_lines.append({"type": "add", "text": raw_line[1:], "line_number": line_num})
        elif raw_line.startswith("-"):
            diff_lines.append({"type": "del", "text": raw_line[1:], "line_number": line_num})
        else:
            diff_lines.append({"type": "ctx", "text": raw_line[1:] if raw_line.startswith(" ") else raw_line, "line_number": line_num})
    return diff_lines


def remediate_model_run(
    db: Session,
    analysis: Analysis,
    orig_run: ModelRun,
    prompt_profile: str | None = None,
    auto_reverify: bool = True,
    target_finding_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Remediate an existing ModelRun using engine.remediate_report and optionally create a verified run."""
    if not orig_run.parsed_report or not isinstance(orig_run.parsed_report, dict):
        raise ValueError("Run has no valid parsed_report to remediate.")

    verification_arg = None
    if target_finding_ids:
        selected = db.execute(
            select(Finding).where(Finding.run_id == orig_run.id, Finding.id.in_(target_finding_ids))
        ).scalars().all()
        verification_arg = [
            {
                "claim_id": f.claim_id,
                "category": f.category,
                "status": f.status,
                "severity": f.severity,
                "evidence": f.evidence,
                "reason_code": f.reason_code,
            }
            for f in selected
        ]

    rem = remediate_report(analysis.canonical_event, orig_run.parsed_report, verification_arg)
    repaired_report = rem["repaired_report"]
    diff_lines = build_json_diff_lines(orig_run.parsed_report, repaired_report)
    issues_before = int(rem["summary"]["issues_before"])
    issues_after = int(rem["summary"]["issues_after"])
    resolved_count = max(0, issues_before - issues_after)
    remaining_count = issues_after

    remediation_meta = {
        "original_run_id": orig_run.id,
        "diff": diff_lines,
        "field_diffs": rem["diff"],
        "hardened_prompt_recommendations": rem["hardened_prompt_recommendations"],
        "summary": rem["summary"],
        "resolved_count": resolved_count,
        "remaining_count": remaining_count,
    }
    orig_run.remediation_json = remediation_meta

    new_run: ModelRun | None = None
    verdict = "PASS" if remaining_count == 0 else "WARN"
    if auto_reverify:
        raw_repaired = json.dumps(repaired_report, ensure_ascii=False)
        new_run = ModelRun(
            analysis_id=analysis.id,
            provider=orig_run.provider,
            model_name=orig_run.model_name,
            model_revision=orig_run.model_revision,
            prompt_profile=prompt_profile or orig_run.prompt_profile,
            prompt_version=orig_run.prompt_version,
            prompt_sha256=orig_run.prompt_sha256,
            input_sha256=orig_run.input_sha256,
            output_sha256=sha256_text(raw_repaired),
            is_simulated=orig_run.is_simulated,
            status="completed",
            request_payload={
                "remediated_from_run_id": orig_run.id,
                "prompt_profile": prompt_profile or orig_run.prompt_profile,
            },
            raw_response=raw_repaired,
            parsed_report=repaired_report,
            schema_valid=True,
            latency_ms=1,
            remediation_json=remediation_meta,
            completed_at=datetime.now(timezone.utc),
        )
        db.add(new_run)
        db.flush()
        _persist_verification(db, new_run, repaired_report, analysis.canonical_event)
        verdict = new_run.verdict or verdict
        analysis.status = "completed"

    db.add(AuditEvent(
        action="model_run_remediated",
        entity_type="model_run",
        entity_id=new_run.id if new_run else orig_run.id,
        details={
            "analysis_id": analysis.id,
            "original_run_id": orig_run.id,
            "resolved_count": resolved_count,
            "remaining_count": remaining_count,
            "auto_reverify": auto_reverify,
        },
    ))
    db.commit()
    if new_run is not None:
        db.refresh(new_run)

    return {
        "original_run_id": orig_run.id,
        "remediated_run_obj": new_run,
        "remediated_report": repaired_report,
        "diff": diff_lines,
        "field_diffs": rem["diff"],
        "hardened_prompt_recommendations": rem["hardened_prompt_recommendations"],
        "summary": (
            f"Applied {rem['summary']['changes_applied']} remediation(s): "
            f"resolved {resolved_count} issue(s), {remaining_count} remaining."
        ),
        "resolved_count": resolved_count,
        "remaining_count": remaining_count,
        "verdict": verdict,
    }


def compare_model_runs(
    db: Session,
    analysis_id: str,
    run_a: ModelRun,
    run_b: ModelRun,
) -> dict[str, Any]:
    """Compare two ModelRun instances on the same analysis, returning metric deltas, claim diffs, and report diff."""
    findings_a = db.execute(select(Finding).where(Finding.run_id == run_a.id)).scalars().all()
    findings_b = db.execute(select(Finding).where(Finding.run_id == run_b.id)).scalars().all()
    claims_a = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == run_a.id)).scalars().all()
    claims_b = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == run_b.id)).scalars().all()

    def _counts(flist: list[Finding]) -> dict[str, int]:
        return {
            "total": len(flist),
            "supported": sum(1 for f in flist if f.status == "supported"),
            "unsupported": sum(1 for f in flist if f.status == "unsupported"),
            "contradicted": sum(1 for f in flist if f.status == "contradicted"),
            "not_assessable": sum(1 for f in flist if f.status == "not_assessable"),
        }

    ca = _counts(findings_a)
    cb = _counts(findings_b)
    conf_a = run_a.confidence if run_a.confidence is not None else compute_verdict_and_confidence(findings_a, run_a.schema_valid, run_a.status)[1]
    conf_b = run_b.confidence if run_b.confidence is not None else compute_verdict_and_confidence(findings_b, run_b.schema_valid, run_b.status)[1]
    verdict_a = run_a.verdict or compute_verdict_and_confidence(findings_a, run_a.schema_valid, run_a.status)[0]
    verdict_b = run_b.verdict or compute_verdict_and_confidence(findings_b, run_b.schema_valid, run_b.status)[0]

    lat_delta = (
        (run_b.latency_ms - run_a.latency_ms)
        if (run_a.latency_ms is not None and run_b.latency_ms is not None)
        else None
    )

    metrics = [
        {
            "metric": "confidence",
            "label": "Verification Confidence",
            "run_a": conf_a,
            "run_b": conf_b,
            "delta": round(conf_b - conf_a, 4),
            "improved": conf_b > conf_a,
        },
        {
            "metric": "supported_findings",
            "label": "Supported Checks",
            "run_a": ca["supported"],
            "run_b": cb["supported"],
            "delta": cb["supported"] - ca["supported"],
            "improved": cb["supported"] > ca["supported"],
        },
        {
            "metric": "unsupported_findings",
            "label": "Unsupported Findings",
            "run_a": ca["unsupported"],
            "run_b": cb["unsupported"],
            "delta": cb["unsupported"] - ca["unsupported"],
            "improved": cb["unsupported"] < ca["unsupported"],
        },
        {
            "metric": "contradicted_findings",
            "label": "Contradicted Findings",
            "run_a": ca["contradicted"],
            "run_b": cb["contradicted"],
            "delta": cb["contradicted"] - ca["contradicted"],
            "improved": cb["contradicted"] < ca["contradicted"],
        },
        {
            "metric": "latency_ms",
            "label": "Latency (ms)",
            "run_a": run_a.latency_ms,
            "run_b": run_b.latency_ms,
            "delta": lat_delta,
            "improved": (lat_delta < 0) if lat_delta is not None else None,
        },
    ]

    # Map claim/finding status across both runs
    status_by_key_a = {f.claim_id: (f.status, f.claim_text or f.title) for f in findings_a if f.claim_id}
    status_by_key_b = {f.claim_id: (f.status, f.claim_text or f.title) for f in findings_b if f.claim_id}
    for c in claims_a:
        status_by_key_a.setdefault(c.claim_key, ("extracted", c.normalized_proposition))
    for c in claims_b:
        status_by_key_b.setdefault(c.claim_key, ("extracted", c.normalized_proposition))

    all_keys = sorted(set(status_by_key_a.keys()) | set(status_by_key_b.keys()))
    claim_diffs: list[dict[str, Any]] = []
    for k in all_keys:
        st_a, txt_a = status_by_key_a.get(k, ("absent", ""))
        st_b, txt_b = status_by_key_b.get(k, ("absent", ""))
        if st_a == st_b:
            note = "unchanged"
        elif st_a in ("unsupported", "contradicted") and st_b in ("supported", "absent"):
            note = "resolved"
        elif st_b in ("unsupported", "contradicted") and st_a in ("supported", "absent"):
            note = "regressed"
        else:
            note = f"{st_a} -> {st_b}"
        claim_diffs.append({
            "claim_key": k,
            "text": txt_b or txt_a,
            "status_a": st_a,
            "status_b": st_b,
            "delta_note": note,
        })

    report_diff = build_json_diff_lines(run_a.parsed_report, run_b.parsed_report)
    return {
        "analysis_id": analysis_id,
        "verdict_a": verdict_a,
        "verdict_b": verdict_b,
        "metrics": metrics,
        "claim_diffs": claim_diffs,
        "report_diff": report_diff,
        "findings_a": findings_a,
        "findings_b": findings_b,
        "claims_a": claims_a,
        "claims_b": claims_b,
    }
