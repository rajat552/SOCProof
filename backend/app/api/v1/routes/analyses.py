from __future__ import annotations
from fastapi import APIRouter, Body, Depends, HTTPException, UploadFile, File, Form, Query, Response
from sqlalchemy.orm import Session
from sqlalchemy import select, desc, func
from backend.app.core.db import get_db
from backend.app.core.utils import sha256_text, redact_sensitive_text
from backend.app.core.config import settings
from backend.app.core.errors import api_response, AppError
from backend.app.models.entities import Analysis, ModelRun, Finding, FindingReview, GeneratedClaim, AuditEvent
from backend.app.schemas.common import (
    AnalysisCreate,
    AnalysisPatch,
    RunModelRequest,
    RemediateRunRequest,
    FindingReviewRequest,
    RedactionPreviewRequest,
)
from backend.app.services.ingestion import parse_raw_input, build_canonical_payload, validate_upload_filename
from backend.app.services.runs import (
    run_model_for_analysis,
    reverify_model_run,
    remediate_model_run,
    compare_model_runs,
    compute_verdict_and_confidence,
)
from backend.app.services.exports import export_analysis_run
from backend.app.services.auth import require_user_if_enabled

router = APIRouter()


def _analysis_to_out(a: Analysis) -> dict:
    return {
        "id": a.id,
        "title": a.title,
        "source_type": a.source_type,
        "raw_input": a.raw_input,
        "canonical_event": a.canonical_event,
        "input_hash": a.input_hash,
        "language": getattr(a, "language", "en") or "en",
        "data_classification": getattr(a, "data_classification", "demo") or "demo",
        "status": a.status,
        "notes": a.notes,
        "created_at": a.created_at,
        "updated_at": a.updated_at,
    }


def _finding_to_out(f: Finding) -> dict:
    return {
        "id": f.id,
        "run_id": f.run_id,
        "claim_id": f.claim_id,
        "category": f.category,
        "status": f.status,
        "severity": f.severity,
        "title": f.title,
        "claim_text": f.claim_text,
        "field_path": f.field_path,
        "evidence": f.evidence,
        "reason_code": f.reason_code,
        "explanation": f.explanation,
        "recommendation": f.recommendation,
        "requires_human_review": f.requires_human_review,
        "review_status": f.review_status,
        "reviewer_note": f.reviewer_note,
        "trail_category": getattr(f, "trail_category", None),
        "atlas_technique": getattr(f, "atlas_technique", None),
        "created_at": f.created_at,
    }


def _run_to_out(r: ModelRun, findings: list[Finding], claims: list[GeneratedClaim] | None = None) -> dict:
    verdict = getattr(r, "verdict", None)
    confidence = getattr(r, "confidence", None)
    if verdict is None or confidence is None:
        comp_v, comp_c = compute_verdict_and_confidence(findings, r.schema_valid, r.status)
        verdict = verdict or comp_v
        confidence = confidence if confidence is not None else comp_c
    return {
        "id": r.id,
        "analysis_id": r.analysis_id,
        "provider": r.provider,
        "model_name": r.model_name,
        "model_revision": r.model_revision,
        "prompt_profile": r.prompt_profile,
        "prompt_version": r.prompt_version,
        "prompt_sha256": r.prompt_sha256,
        "input_sha256": r.input_sha256,
        "output_sha256": r.output_sha256,
        "is_simulated": r.is_simulated,
        "provider_request_id": r.provider_request_id,
        "input_tokens": r.input_tokens,
        "output_tokens": r.output_tokens,
        "status": r.status,
        "parsed_report": r.parsed_report,
        "schema_valid": r.schema_valid,
        "error_code": r.error_code,
        "error_message": r.error_message,
        "latency_ms": r.latency_ms,
        "verifier_version": r.verifier_version,
        "attack_snapshot_version": r.attack_snapshot_version,
        "verdict": verdict,
        "confidence": confidence,
        "created_at": r.created_at,
        "completed_at": r.completed_at,
        "findings": [_finding_to_out(f) for f in findings],
        "claims": [
            {
                "id": c.id,
                "claim_key": c.claim_key,
                "original_text": c.original_text,
                "normalized_proposition": c.normalized_proposition,
                "claim_type": c.claim_type,
                "evidence_refs": c.evidence_refs,
                "extractor_version": c.extractor_version,
            }
            for c in (claims or [])
        ],
    }


@router.post("/analyses/redaction-preview")
def redaction_preview(payload: RedactionPreviewRequest, _user: dict = Depends(require_user_if_enabled)):
    redacted, items = redact_sensitive_text(payload.raw_input)
    return api_response({
        "redacted_preview": redacted,
        "redaction_count": len(items),
        "detections": items,
    })


@router.post("/analyses")
def create_analysis(payload: AnalysisCreate, db: Session = Depends(get_db), user: dict = Depends(require_user_if_enabled)):
    if len(payload.raw_input.encode("utf-8")) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Input exceeds maximum allowed size.")
    try:
        events, detected = parse_raw_input(payload.raw_input, payload.source_type)
        if len(events) > settings.max_jsonl_records:
            raise ValueError(f"Record count ({len(events)}) exceeds maximum ({settings.max_jsonl_records}).")
        canonical = build_canonical_payload(events, detected)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    a = Analysis(
        title=payload.title.strip(),
        source_type=detected,
        raw_input=payload.raw_input,
        canonical_event=canonical,
        input_hash=sha256_text(payload.raw_input),
        language=payload.language,
        data_classification=payload.data_classification,
        is_benchmark_internal=False,
        status="ready",
        notes=payload.notes,
    )
    db.add(a)
    db.flush()
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="analysis_created",
        entity_type="analysis",
        entity_id=a.id,
        details={"source_type": detected, "event_count": len(events)},
    ))
    db.commit()
    db.refresh(a)
    return api_response(_analysis_to_out(a))


@router.post("/analyses/import")
async def import_analysis(
    file: UploadFile = File(...),
    title: str = Form(""),
    notes: str = Form(""),
    language: str = Form("en"),
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    try:
        safe_filename = validate_upload_filename(file.filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    content = await file.read()
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="File exceeds maximum allowed size.")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be UTF-8 encoded.")
    try:
        events, detected = parse_raw_input(text, "manual", filename=safe_filename)
        if len(events) > settings.max_jsonl_records:
            raise ValueError(f"Record count ({len(events)}) exceeds maximum ({settings.max_jsonl_records}).")
        canonical = build_canonical_payload(events, detected)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    a = Analysis(
        title=(title.strip() or safe_filename or "Imported analysis"),
        source_type=detected,
        raw_input=text,
        canonical_event=canonical,
        input_hash=sha256_text(text),
        language=language or "en",
        is_benchmark_internal=False,
        status="ready",
        notes=notes or None,
    )
    db.add(a)
    db.flush()
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="analysis_imported",
        entity_type="analysis",
        entity_id=a.id,
        details={"detected_type": detected, "event_count": len(events), "filename": safe_filename},
    ))
    db.commit()
    db.refresh(a)
    return api_response(_analysis_to_out(a), filename=safe_filename, detected_type=detected)


@router.get("/analyses")
def list_analyses(
    db: Session = Depends(get_db),
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    source_type: str | None = None,
    _user: dict = Depends(require_user_if_enabled),
):
    stmt = select(Analysis).where(Analysis.is_benchmark_internal.is_(False))
    count_stmt = select(func.count()).select_from(Analysis).where(Analysis.is_benchmark_internal.is_(False))
    if status:
        stmt = stmt.where(Analysis.status == status)
        count_stmt = count_stmt.where(Analysis.status == status)
    if source_type:
        stmt = stmt.where(Analysis.source_type == source_type)
        count_stmt = count_stmt.where(Analysis.source_type == source_type)
    items = db.execute(stmt.order_by(desc(Analysis.created_at)).limit(min(limit, 100)).offset(offset)).scalars().all()
    total = db.execute(count_stmt).scalar() or 0
    return api_response([_analysis_to_out(a) for a in items], total=total, limit=limit, offset=offset)


@router.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: str, db: Session = Depends(get_db), _user: dict = Depends(require_user_if_enabled)):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    runs = db.execute(select(ModelRun).where(ModelRun.analysis_id == analysis_id).order_by(desc(ModelRun.created_at))).scalars().all()
    run_summaries = []
    for r in runs:
        finding_counts = {
            "total": len(r.findings),
            "unsupported": sum(1 for f in r.findings if f.status == "unsupported"),
            "contradicted": sum(1 for f in r.findings if f.status == "contradicted"),
            "supported": sum(1 for f in r.findings if f.status == "supported"),
            "not_assessable": sum(1 for f in r.findings if f.status == "not_assessable"),
        }
        verdict = getattr(r, "verdict", None)
        confidence = getattr(r, "confidence", None)
        if verdict is None or confidence is None:
            comp_v, comp_c = compute_verdict_and_confidence(r.findings, r.schema_valid, r.status)
            verdict = verdict or comp_v
            confidence = confidence if confidence is not None else comp_c
        run_summaries.append({
            "id": r.id,
            "provider": r.provider,
            "model_name": r.model_name,
            "is_simulated": r.is_simulated,
            "prompt_profile": r.prompt_profile,
            "status": r.status,
            "schema_valid": r.schema_valid,
            "verdict": verdict,
            "confidence": confidence,
            "created_at": r.created_at,
            "completed_at": r.completed_at,
            "latency_ms": r.latency_ms,
            "attack_snapshot_version": r.attack_snapshot_version,
            "finding_counts": finding_counts,
        })
    return api_response({**_analysis_to_out(a), "runs": run_summaries})


@router.patch("/analyses/{analysis_id}")
def update_analysis(analysis_id: str, payload: AnalysisPatch, db: Session = Depends(get_db), _user: dict = Depends(require_user_if_enabled)):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    if payload.title is not None:
        a.title = payload.title.strip()
    if payload.notes is not None:
        a.notes = payload.notes
    if payload.language is not None:
        a.language = payload.language
    db.commit()
    db.refresh(a)
    return api_response(_analysis_to_out(a))


@router.delete("/analyses/{analysis_id}")
def delete_analysis(analysis_id: str, db: Session = Depends(get_db), user: dict = Depends(require_user_if_enabled)):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="analysis_deleted",
        entity_type="analysis",
        entity_id=analysis_id,
    ))
    db.delete(a)
    db.commit()
    return api_response({"deleted": True, "id": analysis_id})


@router.post("/analyses/{analysis_id}/runs")
async def create_model_run(
    analysis_id: str,
    payload: RunModelRequest,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    run = await run_model_for_analysis(
        db,
        a,
        payload.provider,
        payload.model_name,
        payload.prompt_profile,
        base_url=payload.base_url,
        api_key=payload.api_key,
        external_sharing_confirmed=payload.external_sharing_confirmed,
    )
    db.refresh(run)
    findings = db.execute(select(Finding).where(Finding.run_id == run.id).order_by(Finding.created_at)).scalars().all()
    claims = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == run.id)).scalars().all()
    return api_response(_run_to_out(run, findings, claims))


@router.post("/analyses/{analysis_id}/runs/{run_id}/remediate")
def remediate_run_endpoint(
    analysis_id: str,
    run_id: str,
    payload: RemediateRunRequest = Body(default_factory=RemediateRunRequest),
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    orig_run = db.get(ModelRun, run_id)
    if not orig_run or orig_run.analysis_id != analysis_id:
        raise HTTPException(status_code=404, detail="Model run not found for analysis.")
    try:
        res = remediate_model_run(
            db,
            a,
            orig_run,
            prompt_profile=payload.prompt_profile,
            auto_reverify=payload.auto_reverify,
            target_finding_ids=payload.target_finding_ids,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    rem_run_out = None
    new_run = res["remediated_run_obj"]
    if new_run is not None:
        new_findings = db.execute(select(Finding).where(Finding.run_id == new_run.id).order_by(Finding.created_at)).scalars().all()
        new_claims = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == new_run.id)).scalars().all()
        rem_run_out = _run_to_out(new_run, new_findings, new_claims)

    return api_response({
        "original_run_id": res["original_run_id"],
        "remediated_run": rem_run_out,
        "remediated_report": res["remediated_report"],
        "diff": res["diff"],
        "field_diffs": res["field_diffs"],
        "hardened_prompt_recommendations": res["hardened_prompt_recommendations"],
        "summary": res["summary"],
        "resolved_count": res["resolved_count"],
        "remaining_count": res["remaining_count"],
        "verdict": res["verdict"],
    })


@router.get("/analyses/{analysis_id}/compare")
def compare_runs_endpoint(
    analysis_id: str,
    run_a: str = Query(..., description="Baseline run ID"),
    run_b: str = Query(..., description="Comparison run ID"),
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    a = db.get(Analysis, analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    ra = db.get(ModelRun, run_a)
    rb = db.get(ModelRun, run_b)
    if not ra or ra.analysis_id != analysis_id:
        raise HTTPException(status_code=404, detail=f"Run '{run_a}' not found for analysis.")
    if not rb or rb.analysis_id != analysis_id:
        raise HTTPException(status_code=404, detail=f"Run '{run_b}' not found for analysis.")

    comp = compare_model_runs(db, analysis_id, ra, rb)
    return api_response({
        "analysis_id": analysis_id,
        "run_a": _run_to_out(ra, comp["findings_a"], comp["claims_a"]),
        "run_b": _run_to_out(rb, comp["findings_b"], comp["claims_b"]),
        "verdict_a": comp["verdict_a"],
        "verdict_b": comp["verdict_b"],
        "metrics": comp["metrics"],
        "claim_diffs": comp["claim_diffs"],
        "report_diff": comp["report_diff"],
    })


@router.get("/runs/{run_id}")
def get_run(run_id: str, db: Session = Depends(get_db), _user: dict = Depends(require_user_if_enabled)):
    r = db.get(ModelRun, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Run not found.")
    findings = db.execute(select(Finding).where(Finding.run_id == r.id).order_by(Finding.created_at)).scalars().all()
    claims = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == r.id)).scalars().all()
    return api_response(_run_to_out(r, findings, claims))


@router.post("/runs/{run_id}/verify")
def reverify_run(run_id: str, db: Session = Depends(get_db), _user: dict = Depends(require_user_if_enabled)):
    r = db.get(ModelRun, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Run not found.")
    a = db.get(Analysis, r.analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Parent analysis not found.")
    try:
        updated = reverify_model_run(db, r, a)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    findings = db.execute(select(Finding).where(Finding.run_id == updated.id).order_by(Finding.created_at)).scalars().all()
    claims = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == updated.id)).scalars().all()
    return api_response(_run_to_out(updated, findings, claims))


@router.get("/runs/{run_id}/export")
def export_run(
    run_id: str,
    format: str = "json",
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    r = db.get(ModelRun, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Run not found.")
    a = db.get(Analysis, r.analysis_id)
    if not a:
        raise HTTPException(status_code=404, detail="Parent analysis not found.")
    findings = db.execute(select(Finding).where(Finding.run_id == r.id).order_by(Finding.created_at)).scalars().all()
    claims = db.execute(select(GeneratedClaim).where(GeneratedClaim.run_id == r.id)).scalars().all()
    content, media_type, filename = export_analysis_run(a, r, findings, fmt=format, claims=claims)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="run_exported",
        entity_type="model_run",
        entity_id=r.id,
        details={"format": format},
    ))
    db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/findings")
def list_findings(
    status: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    stmt = select(Finding)
    if status:
        stmt = stmt.where(Finding.status == status)
    if category:
        stmt = stmt.where(Finding.category == category)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    items = db.execute(stmt.order_by(desc(Finding.created_at)).limit(min(limit, 100)).offset(offset)).scalars().all()
    return api_response([_finding_to_out(f) for f in items], limit=limit, offset=offset)


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, db: Session = Depends(get_db), _user: dict = Depends(require_user_if_enabled)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    reviews = db.execute(
        select(FindingReview).where(FindingReview.finding_id == f.id).order_by(desc(FindingReview.created_at))
    ).scalars().all()
    return api_response({
        **_finding_to_out(f),
        "reviews": [
            {
                "id": rv.id,
                "reviewer_name": rv.reviewer_name,
                "review_status": rv.review_status,
                "rationale": rv.rationale,
                "created_at": rv.created_at,
            }
            for rv in reviews
        ],
    })


@router.post("/findings/{finding_id}/review")
@router.patch("/findings/{finding_id}/review")
def review_finding(
    finding_id: str,
    payload: FindingReviewRequest,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    if payload.review_status == "disputed" and not (payload.reviewer_note or "").strip():
        raise AppError("VALIDATION_ERROR", "A rationale note is required when disputing a finding.", status_code=400)
    f.review_status = payload.review_status
    f.reviewer_note = payload.reviewer_note
    rv = FindingReview(
        finding_id=f.id,
        reviewer_name=user.get("display_name", "local-analyst"),
        review_status=payload.review_status,
        rationale=payload.reviewer_note,
    )
    db.add(rv)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="finding_reviewed",
        entity_type="finding",
        entity_id=f.id,
        details={"review_status": payload.review_status},
    ))
    db.commit()
    db.refresh(f)
    return api_response({"id": f.id, "review_status": f.review_status, "reviewer_note": f.reviewer_note})


@router.post("/findings/{finding_id}/regression-case")
def create_regression_case_from_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    from backend.app.models.entities import BenchmarkSuite, BenchmarkCase
    from backend.app.services.benchmarks import compute_suite_sha256

    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    run = db.get(ModelRun, f.run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Model run not found.")
    analysis = db.get(Analysis, run.analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found.")

    suite_name = "SOCProof Analyst Regression Suite"
    suite = db.execute(select(BenchmarkSuite).where(BenchmarkSuite.name == suite_name)).scalar_one_or_none()
    if not suite:
        suite = BenchmarkSuite(
            name=suite_name,
            version="v1",
            description="Regression test cases promoted from analyst-reviewed verification findings.",
            provenance_class="mixed",
            frozen=False,
        )
        db.add(suite)
        db.flush()

    existing_count = len(db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id)).scalars().all())
    case_key = f"REG-{existing_count + 1:03d}"
    case = BenchmarkCase(
        suite_id=suite.id,
        case_key=case_key,
        title=f"Regression: {f.title[:180]}",
        category=f.category,
        provenance="natural",
        case_kind="natural",
        language=analysis.language or "en",
        input_event=analysis.canonical_event or {"raw": analysis.raw_input},
        injected_report=run.parsed_report if isinstance(run.parsed_report, dict) else None,
        expected={
            "should_flag": f.status != "supported",
            "expected_any_of_categories": [f.category],
            "provenance": "natural",
            "category": f.category,
            "source_finding_id": f.id,
        },
        notes=f"Promoted from finding {f.id} ({f.reason_code}) by {user.get('display_name', 'analyst')}.",
    )
    db.add(case)
    db.flush()
    all_cases = db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id)).scalars().all()
    suite.suite_sha256 = compute_suite_sha256(all_cases)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="finding_promoted_to_regression",
        entity_type="benchmark_case",
        entity_id=case.id,
        details={"finding_id": f.id, "suite_id": suite.id, "case_key": case_key},
    ))
    db.commit()
    db.refresh(case)
    return api_response({
        "case_id": case.id,
        "case_key": case.case_key,
        "suite_id": suite.id,
        "suite_name": suite.name,
    })
