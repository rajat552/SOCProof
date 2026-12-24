from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session
from sqlalchemy import select, desc, func
from backend.app.core.db import get_db
from backend.app.core.errors import api_response, AppError
from backend.app.models.entities import BenchmarkSuite, BenchmarkCase, BenchmarkRun, BenchmarkCaseResult, AuditEvent
from backend.app.schemas.common import BenchmarkRunRequest, BenchmarkSuiteCreate, BenchmarkCasesImportRequest
from backend.app.services.auth import require_user_if_enabled
from backend.app.services.benchmarks import run_benchmark_suite, freeze_suite
from backend.app.services.exports import export_benchmark_run
from backend.app.workers.runner import enqueue_benchmark_run_job, job_to_out

router = APIRouter()


def _suite_to_out(s: BenchmarkSuite, case_count: int) -> dict:
    return {
        "id": s.id,
        "name": s.name,
        "description": s.description,
        "version": s.version,
        "provenance_class": getattr(s, "provenance_class", "mixed"),
        "dataset_source": getattr(s, "dataset_source", None),
        "license": getattr(s, "license", None),
        "suite_sha256": getattr(s, "suite_sha256", None),
        "frozen": s.frozen,
        "created_at": s.created_at,
        "case_count": case_count,
    }


@router.get("/benchmarks/suites")
def list_suites(
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    suites = db.execute(select(BenchmarkSuite).order_by(desc(BenchmarkSuite.created_at))).scalars().all()
    data = []
    for s in suites:
        case_count = db.execute(select(func.count()).select_from(BenchmarkCase).where(BenchmarkCase.suite_id == s.id)).scalar() or 0
        data.append(_suite_to_out(s, case_count))
    return api_response(data, total=len(data))


@router.post("/benchmarks/suites")
def create_suite(
    payload: BenchmarkSuiteCreate,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    s = BenchmarkSuite(
        name=payload.name.strip(),
        description=payload.description,
        version=payload.version,
        provenance_class=payload.provenance_class,
        dataset_source=payload.dataset_source,
        license=payload.license,
        frozen=False,
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    return api_response(_suite_to_out(s, 0))


@router.get("/benchmarks/suites/{suite_id}")
def get_suite(
    suite_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    s = db.get(BenchmarkSuite, suite_id)
    if not s:
        raise HTTPException(status_code=404, detail="Suite not found.")
    cases = db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == suite_id).order_by(BenchmarkCase.case_key)).scalars().all()
    return api_response({
        **_suite_to_out(s, len(cases)),
        "cases": [
            {
                "id": c.id,
                "case_key": c.case_key,
                "title": c.title,
                "category": c.category,
                "provenance": c.provenance,
                "case_kind": getattr(c, "case_kind", "natural"),
                "language": c.language,
                "input_event": c.input_event,
                "has_injected_report": c.injected_report is not None,
                "expected": c.expected,
                "notes": c.notes,
            }
            for c in cases
        ],
    })


@router.post("/benchmarks/suites/{suite_id}/cases/import")
def import_suite_cases(
    suite_id: str,
    payload: BenchmarkCasesImportRequest,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    s = db.get(BenchmarkSuite, suite_id)
    if not s:
        raise HTTPException(status_code=404, detail="Suite not found.")
    if s.frozen:
        raise AppError("CONFLICT", "Cannot modify a frozen benchmark suite. Create a new suite version instead.", status_code=409)
    added = 0
    for item in payload.cases:
        db.add(BenchmarkCase(
            suite_id=s.id,
            case_key=item.case_key,
            title=item.title,
            category=item.category,
            provenance=item.provenance,
            case_kind=item.case_kind,
            language=item.language,
            input_event=item.input_event,
            injected_report=item.injected_report,
            expected=item.expected,
            notes=item.notes,
        ))
        added += 1
    db.commit()
    total = db.execute(select(func.count()).select_from(BenchmarkCase).where(BenchmarkCase.suite_id == s.id)).scalar() or 0
    return api_response({"suite_id": s.id, "added": added, "total_cases": total})


@router.post("/benchmarks/suites/{suite_id}/freeze")
def freeze_benchmark_suite(
    suite_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    s = db.get(BenchmarkSuite, suite_id)
    if not s:
        raise HTTPException(status_code=404, detail="Suite not found.")
    try:
        s = freeze_suite(db, s)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    count = db.execute(select(func.count()).select_from(BenchmarkCase).where(BenchmarkCase.suite_id == s.id)).scalar() or 0
    return api_response(_suite_to_out(s, count))


@router.post("/benchmarks/runs")
async def create_benchmark_run(
    payload: BenchmarkRunRequest,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    suite = db.get(BenchmarkSuite, payload.suite_id)
    if not suite:
        raise HTTPException(status_code=404, detail="Suite not found.")
    if not suite.frozen:
        raise AppError("BENCHMARK_NOT_FROZEN", "Benchmark suite must be frozen before running.", status_code=400)

    if payload.async_mode:
        job, brun = enqueue_benchmark_run_job(
            db,
            suite,
            payload.provider,
            payload.model_name,
            payload.prompt_profile,
            idempotency_key=payload.idempotency_key,
            base_url=payload.base_url,
            api_key=payload.api_key,
        )
        return api_response({
            **_run_out(brun),
            "job_id": job.id,
            "job": job_to_out(job),
        })

    run = await run_benchmark_suite(
        db,
        suite,
        payload.provider,
        payload.model_name,
        payload.prompt_profile,
        base_url=payload.base_url,
        api_key=payload.api_key,
    )
    return api_response(_run_out(run))


@router.get("/benchmarks/runs")
def list_benchmark_runs(
    db: Session = Depends(get_db),
    limit: int = 50,
    offset: int = 0,
    _user: dict = Depends(require_user_if_enabled),
):
    runs = db.execute(select(BenchmarkRun).order_by(desc(BenchmarkRun.created_at)).limit(min(limit, 200)).offset(offset)).scalars().all()
    total = db.execute(select(func.count()).select_from(BenchmarkRun)).scalar() or 0
    return api_response([_run_out(r) for r in runs], total=total, limit=limit, offset=offset)


@router.get("/benchmarks/runs/{run_id}")
def get_benchmark_run(
    run_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    r = db.get(BenchmarkRun, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Benchmark run not found.")
    results = db.execute(select(BenchmarkCaseResult).where(BenchmarkCaseResult.run_id == run_id)).scalars().all()
    case_ids = [res.case_id for res in results]
    cases = {}
    if case_ids:
        for c in db.execute(select(BenchmarkCase).where(BenchmarkCase.id.in_(case_ids))).scalars().all():
            cases[c.id] = c
    result_rows = []
    for res in results:
        c = cases.get(res.case_id)
        result_rows.append({
            "id": res.id,
            "case_id": res.case_id,
            "case_key": c.case_key if c else None,
            "case_title": c.title if c else None,
            "category": c.category if c else None,
            "provenance": c.provenance if c else None,
            "language": c.language if c else "en",
            "model_run_id": res.model_run_id,
            "passed": res.passed,
            "outcome": res.outcome,
            "expected": res.expected,
            "observed": res.observed,
            "details": res.details,
        })
    return api_response({**_run_out(r), "results": result_rows})


@router.get("/benchmarks/runs/{run_id}/export")
def export_benchmark(
    run_id: str,
    format: str = "json",
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    r = db.get(BenchmarkRun, run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Benchmark run not found.")
    results = db.execute(select(BenchmarkCaseResult).where(BenchmarkCaseResult.run_id == run_id)).scalars().all()
    case_ids = [res.case_id for res in results]
    cases = {}
    if case_ids:
        for c in db.execute(select(BenchmarkCase).where(BenchmarkCase.id.in_(case_ids))).scalars().all():
            cases[c.id] = c
    content, media_type, filename = export_benchmark_run(r, results, cases, fmt=format)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="benchmark_exported",
        entity_type="benchmark_run",
        entity_id=r.id,
        details={"format": format},
    ))
    db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _run_out(r: BenchmarkRun) -> dict:
    return {
        "id": r.id,
        "suite_id": r.suite_id,
        "provider": r.provider,
        "model_name": r.model_name,
        "execution_mode": getattr(r, "execution_mode", "model_adapter"),
        "is_simulated": getattr(r, "is_simulated", True),
        "prompt_profile": r.prompt_profile,
        "verifier_version": getattr(r, "verifier_version", "verifier-v1"),
        "attack_snapshot_version": getattr(r, "attack_snapshot_version", None),
        "suite_sha256": getattr(r, "suite_sha256", None),
        "status": r.status,
        "total_cases": r.total_cases,
        "completed_cases": r.completed_cases,
        "metrics": r.metrics,
        "error_message": r.error_message,
        "created_at": r.created_at,
        "completed_at": r.completed_at,
    }
