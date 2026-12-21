from __future__ import annotations
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from backend.app.core.db import get_db
from backend.app.core.errors import api_response
from backend.app.models.entities import Job

router = APIRouter()


@router.get("/jobs/{job_id}")
def get_job(job_id: str, db: Session = Depends(get_db)):
    j = db.get(Job, job_id)
    if not j:
        raise HTTPException(status_code=404, detail="Job not found.")
    return api_response({
        "id": j.id,
        "job_type": j.job_type,
        "target_id": j.target_id,
        "status": j.status,
        "attempt_count": j.attempt_count,
        "max_attempts": j.max_attempts,
        "progress": j.progress,
        "error_code": j.error_code,
        "error_message": j.error_message,
        "created_at": j.created_at,
        "started_at": j.started_at,
        "completed_at": j.completed_at,
    })


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, db: Session = Depends(get_db)):
    j = db.get(Job, job_id)
    if not j:
        raise HTTPException(status_code=404, detail="Job not found.")
    if j.status in ("succeeded", "failed", "cancelled"):
        return api_response({"id": j.id, "status": j.status, "cancelled": False})
    j.status = "cancelled"
    j.completed_at = datetime.now(timezone.utc)
    db.commit()
    return api_response({"id": j.id, "status": j.status, "cancelled": True})
