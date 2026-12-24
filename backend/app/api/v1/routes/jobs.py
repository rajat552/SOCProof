from __future__ import annotations
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from backend.app.core.db import get_db
from backend.app.core.errors import api_response
from backend.app.models.entities import BenchmarkRun, Job
from backend.app.services.auth import require_user_if_enabled
from backend.app.workers.runner import cancel_job_in_memory, job_to_out

router = APIRouter()


@router.get("/jobs/{job_id}")
def get_job(
    job_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    j = db.get(Job, job_id)
    if not j:
        raise HTTPException(status_code=404, detail="Job not found.")
    return api_response(job_to_out(j))


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    j = db.get(Job, job_id)
    if not j:
        raise HTTPException(status_code=404, detail="Job not found.")
    if j.status in ("succeeded", "failed", "cancelled"):
        return api_response({"id": j.id, "status": j.status, "cancelled": False})

    cancel_job_in_memory(job_id)
    j.status = "cancelled"
    j.completed_at = datetime.now(timezone.utc)
    if j.job_type == "benchmark_run":
        brun = db.get(BenchmarkRun, j.target_id)
        if brun and brun.status in ("queued", "running"):
            brun.status = "cancelled"
            brun.completed_at = datetime.now(timezone.utc)
    db.commit()
    return api_response({"id": j.id, "status": j.status, "cancelled": True})
