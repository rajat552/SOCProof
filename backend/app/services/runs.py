from __future__ import annotations
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.app.models.entities import Analysis, ModelRun, Finding, GeneratedClaim, AuditEvent
from backend.app.core.utils import sha256_text, stable_json
from backend.app.integrations.models.adapter import get_model_adapter, get_prompt_profile
from backend.app.verification.schema_validation import validate_model_report
from backend.app.verification.engine import verify_report_full
from backend.app.integrations.attack.loader import get_attack_reference


def _persist_verification(db: Session, run: ModelRun, parsed: dict, canonical_event: dict) -> None:
    attack_ref = get_attack_reference()
    run.attack_snapshot_version = attack_ref.version
    verified = verify_report_full(parsed, canonical_event, attack_ref)

    for c in verified["claims"]:
        db.add(GeneratedClaim(
            run_id=run.id,
            claim_key=c["claim_key"],
            original_text=c["original_text"],
            normalized_proposition=c["normalized_proposition"],
            claim_type=c["claim_type"],
            evidence_refs=c["evidence_refs"],
            extractor_version=c["extractor_version"],
            model_confidence=c.get("model_confidence"),
        ))

    for f in verified["findings"]:
        db.add(Finding(
            run_id=run.id,
            claim_id=f.get("claim_id"),
            category=f.get("category", "unsupported_claim"),
            status=f.get("status", "not_assessable"),
            severity=f.get("severity", "medium"),
            title=f.get("title", "Finding")[:255],
            claim_text=f.get("claim_text"),
            field_path=f.get("field_path"),
            evidence=f.get("evidence"),
            reason_code=f.get("reason_code", "unspecified"),
            explanation=f.get("explanation", ""),
            recommendation=f.get("recommendation"),
            requires_human_review=bool(f.get("requires_human_review", False)),
        ))


async def run_model_for_analysis(
    db: Session,
    analysis: Analysis,
    provider: str | None,
    model_name: str | None,
    prompt_profile: str,
) -> ModelRun:
    adapter = get_model_adapter(provider, model_name)
    profile = get_prompt_profile(prompt_profile)
    run = ModelRun(
        analysis_id=analysis.id,
        provider=adapter.provider,
        model_name=adapter.model_name,
        prompt_profile=profile["name"],
        prompt_version=profile["version"],
        input_sha256=analysis.input_hash or sha256_text(stable_json(analysis.canonical_event)),
        is_simulated=adapter.is_simulated,
        status="running",
        request_payload={"prompt_profile": profile["name"], "model_name": adapter.model_name, "provider": adapter.provider},
    )
    analysis.status = "running"
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        result = await adapter.generate(analysis.canonical_event, prompt_profile=profile["name"])
        meta = result.get("meta") or {}
        run.raw_response = result.get("raw_text") or ""
        run.output_sha256 = sha256_text(run.raw_response)
        run.latency_ms = result.get("latency_ms")
        run.model_revision = meta.get("model_revision")
        run.prompt_sha256 = meta.get("prompt_sha256")
        run.provider_request_id = meta.get("provider_request_id")
        run.input_tokens = meta.get("input_tokens")
        run.output_tokens = meta.get("output_tokens")
        run.is_simulated = bool(meta.get("is_simulated", adapter.is_simulated))
        run.request_payload = {**(run.request_payload or {}), "adapter_meta": meta}

        parsed, errors = validate_model_report(run.raw_response)
        if errors:
            run.status = "schema_invalid"
            run.schema_valid = False
            run.error_code = "MODEL_OUTPUT_INVALID"
            run.error_message = "; ".join(errors)[:2000]
            run.parsed_report = parsed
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
            details={"analysis_id": analysis.id, "provider": run.provider, "model_name": run.model_name, "status": run.status, "is_simulated": run.is_simulated},
        ))
        db.commit()
        db.refresh(run)
        return run
    except Exception as e:
        run.status = "failed"
        run.error_code = "PROVIDER_UNAVAILABLE"
        run.error_message = str(e)[:2000]
        run.completed_at = datetime.now(timezone.utc)
        analysis.status = "failed"
        db.commit()
        db.refresh(run)
        return run


def reverify_model_run(db: Session, run: ModelRun, analysis: Analysis) -> ModelRun:
    """Re-run deterministic verification against stored raw/parsed output without re-calling the model."""
    if not run.raw_response and not run.parsed_report:
        raise ValueError("Run has no stored output to re-verify.")
    # Clear prior findings and claims for this run before re-verifying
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
        details={"analysis_id": analysis.id, "status": run.status},
    ))
    db.commit()
    db.refresh(run)
    return run
