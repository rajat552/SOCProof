from __future__ import annotations
import json
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from backend.app.core.db import get_db
from backend.app.core.errors import api_response
from backend.app.core.utils import sha256_text
from backend.app.models.entities import AttackSnapshot, AuditEvent
from backend.app.schemas.common import AttackSnapshotImportRequest
from backend.app.integrations.attack.loader import get_attack_reference

router = APIRouter()


@router.get("/references/attack")
def list_attack_snapshots(db: Session = Depends(get_db)):
    snaps = db.execute(select(AttackSnapshot).order_by(desc(AttackSnapshot.imported_at))).scalars().all()
    return api_response([
        {
            "id": s.id,
            "domain": s.domain,
            "version": s.version,
            "source": s.source,
            "sha256": s.sha256,
            "is_default": s.is_default,
            "object_count": s.object_count,
            "imported_at": s.imported_at,
        }
        for s in snaps
    ])


@router.get("/references/attack/{snapshot_id}")
def get_attack_snapshot(snapshot_id: str, db: Session = Depends(get_db)):
    s = db.get(AttackSnapshot, snapshot_id)
    if not s:
        raise HTTPException(status_code=404, detail="ATT&CK snapshot not found.")
    ref = get_attack_reference()
    techniques = list(ref.techniques.values())[:100] if ref.version == s.version else []
    return api_response({
        "id": s.id,
        "domain": s.domain,
        "version": s.version,
        "source": s.source,
        "sha256": s.sha256,
        "is_default": s.is_default,
        "object_count": s.object_count,
        "imported_at": s.imported_at,
        "sample_techniques": techniques,
    })


@router.post("/references/attack/import")
def import_attack_snapshot(payload: AttackSnapshotImportRequest, db: Session = Depends(get_db)):
    existing = db.execute(select(AttackSnapshot).where(AttackSnapshot.version == payload.version)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail=f"ATT&CK snapshot version '{payload.version}' already exists.")
    doc = {
        "version": payload.version,
        "domain": payload.domain,
        "source": payload.source,
        "techniques": payload.techniques,
    }
    raw_json = json.dumps(doc, ensure_ascii=False, indent=2)
    snap_hash = sha256_text(raw_json)
    if payload.set_default:
        for other in db.execute(select(AttackSnapshot)).scalars().all():
            other.is_default = False
    snap = AttackSnapshot(
        domain=payload.domain,
        version=payload.version,
        source=payload.source,
        sha256=snap_hash,
        is_default=payload.set_default,
        object_count=len(payload.techniques),
    )
    db.add(snap)
    db.flush()
    db.add(AuditEvent(
        action="attack_snapshot_imported",
        entity_type="attack_snapshot",
        entity_id=snap.id,
        details={"version": payload.version, "count": len(payload.techniques), "sha256": snap_hash},
    ))
    db.commit()
    db.refresh(snap)
    return api_response({
        "id": snap.id,
        "domain": snap.domain,
        "version": snap.version,
        "sha256": snap.sha256,
        "is_default": snap.is_default,
        "object_count": snap.object_count,
    })


@router.post("/references/attack/{snapshot_id}/activate")
def activate_attack_snapshot(snapshot_id: str, db: Session = Depends(get_db)):
    s = db.get(AttackSnapshot, snapshot_id)
    if not s:
        raise HTTPException(status_code=404, detail="ATT&CK snapshot not found.")
    for other in db.execute(select(AttackSnapshot)).scalars().all():
        other.is_default = (other.id == s.id)
    db.add(AuditEvent(
        action="attack_snapshot_activated",
        entity_type="attack_snapshot",
        entity_id=s.id,
        details={"version": s.version},
    ))
    db.commit()
    return api_response({"id": s.id, "version": s.version, "is_default": True})
