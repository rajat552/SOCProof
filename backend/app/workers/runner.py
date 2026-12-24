from __future__ import annotations
import asyncio
from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy import select
from backend.app.models.entities import BenchmarkSuite, BenchmarkCase, BenchmarkRun, Job, AuditEvent
from backend.app.services.benchmarks import run_benchmark_suite, resolve_execution_provenance

_ACTIVE_TASKS: dict[str, asyncio.Task[Any]] = {}
_CANCELLED_JOBS: set[str] = set()


def cancel_job_in_memory(job_id: str) -> None:
    _CANCELLED_JOBS.add(job_id)
    task = _ACTIVE_TASKS.get(job_id)
    if task and not task.done():
        task.cancel()


def normalize_job_progress(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return max(0, min(100, int(val)))
    if isinstance(val, dict):
        total = val.get("total") or 0
        completed = val.get("completed") or 0
        if total > 0:
            return max(0, min(100, int((completed / total) * 100)))
        if "percent" in val:
            return max(0, min(100, int(val["percent"])))
        return 0
    return None


def job_to_out(j: Job) -> dict[str, Any]:
    return {
        "id": j.id,
        "job_type": j.job_type,
        "target_id": j.target_id,
        "status": j.status,
        "attempt_count": j.attempt_count,
        "max_attempts": j.max_attempts,
        "progress": normalize_job_progress(j.progress),
        "error_code": j.error_code,
        "error_message": j.error_message,
        "created_at": j.created_at,
        "started_at": j.started_at,
        "completed_at": j.completed_at,
    }


async def _run_benchmark_job_task(
    session_factory: sessionmaker,
    job_id: str,
    benchmark_run_id: str,
    suite_id: str,
    provider: str | None,
    model_name: str | None,
    prompt_profile: str,
    base_url: str | None,
    api_key: str | None,
) -> None:
    db = session_factory()
    try:
        job = db.get(Job, job_id)
        brun = db.get(BenchmarkRun, benchmark_run_id)
        suite = db.get(BenchmarkSuite, suite_id)
        if not job or not brun or not suite:
            return
        if job.status == "cancelled" or job_id in _CANCELLED_JOBS:
            brun.status = "cancelled"
            brun.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        job.attempt_count += 1
        job.progress = 0
        db.commit()

        def _on_progress(completed: int, total: int) -> None:
            j = db.get(Job, job_id)
            if j and j.status not in ("cancelled", "succeeded", "failed"):
                j.progress = int((completed / total) * 100) if total > 0 else 100
                db.commit()

        def _is_cancelled() -> bool:
            if job_id in _CANCELLED_JOBS:
                return True
            j = db.get(Job, job_id)
            return bool(j and j.status == "cancelled")

        updated_run = await run_benchmark_suite(
            db,
            suite,
            provider,
            model_name,
            prompt_profile,
            existing_run=brun,
            base_url=base_url,
            api_key=api_key,
            progress_callback=_on_progress,
            is_cancelled_fn=_is_cancelled,
        )

        job = db.get(Job, job_id)
        if job:
            if job_id in _CANCELLED_JOBS or job.status == "cancelled" or updated_run.status == "cancelled":
                job.status = "cancelled"
            elif updated_run.status == "completed":
                job.status = "succeeded"
                job.progress = 100
            else:
                job.status = "failed"
                job.error_code = "BENCHMARK_RUN_FAILED"
                job.error_message = updated_run.error_message
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
    except asyncio.CancelledError:
        j = db.get(Job, job_id)
        br = db.get(BenchmarkRun, benchmark_run_id)
        if j:
            j.status = "cancelled"
            j.completed_at = datetime.now(timezone.utc)
        if br and br.status in ("queued", "running"):
            br.status = "cancelled"
            br.completed_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:
        j = db.get(Job, job_id)
        if j:
            j.status = "failed"
            j.error_code = "WORKER_ERROR"
            j.error_message = str(exc)[:2000]
            j.completed_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        _ACTIVE_TASKS.pop(job_id, None)
        _CANCELLED_JOBS.discard(job_id)
        db.close()


def enqueue_benchmark_run_job(
    db: Session,
    suite: BenchmarkSuite,
    provider: str | None,
    model_name: str | None,
    prompt_profile: str,
    *,
    idempotency_key: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> tuple[Job, BenchmarkRun]:
    """Create a Job + BenchmarkRun (deduplicating by idempotency_key) and schedule background execution."""
    if idempotency_key:
        existing_job = db.execute(
            select(Job).where(Job.idempotency_key == idempotency_key)
        ).scalar_one_or_none()
        if existing_job:
            existing_run = db.get(BenchmarkRun, existing_job.target_id)
            if existing_run:
                return existing_job, existing_run

    cases = db.execute(
        select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id)
    ).scalars().all()
    exec_mode, honest_provider, honest_model, is_simulated = resolve_execution_provenance(
        cases, provider, model_name
    )

    brun = BenchmarkRun(
        suite_id=suite.id,
        provider=honest_provider,
        model_name=honest_model,
        prompt_profile=prompt_profile,
        verifier_version="verifier-v1",
        suite_sha256=suite.suite_sha256,
        execution_mode=exec_mode,
        is_simulated=is_simulated,
        status="queued",
        total_cases=len(cases),
        completed_cases=0,
    )
    db.add(brun)
    db.flush()

    job = Job(
        job_type="benchmark_run",
        target_id=brun.id,
        status="queued",
        idempotency_key=idempotency_key,
        progress=0,
    )
    db.add(job)
    db.flush()
    db.add(AuditEvent(
        action="benchmark_job_enqueued",
        entity_type="job",
        entity_id=job.id,
        details={"benchmark_run_id": brun.id, "suite_id": suite.id, "idempotency_key": idempotency_key},
    ))
    db.commit()
    db.refresh(brun)
    db.refresh(job)

    bind = db.get_bind()
    session_factory = sessionmaker(bind=bind, autoflush=False, autocommit=False, future=True)
    task = asyncio.create_task(
        _run_benchmark_job_task(
            session_factory,
            job.id,
            brun.id,
            suite.id,
            provider,
            model_name,
            prompt_profile,
            base_url,
            api_key,
        )
    )
    _ACTIVE_TASKS[job.id] = task
    return job, brun
