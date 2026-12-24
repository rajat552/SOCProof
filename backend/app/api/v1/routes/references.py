from __future__ import annotations
import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from backend.app.core.db import get_db
from backend.app.core.errors import api_response
from backend.app.core.utils import sha256_text
from backend.app.models.entities import AttackSnapshot, AuditEvent
from backend.app.schemas.common import AttackSnapshotImportRequest
from backend.app.services.auth import require_user_if_enabled
from backend.app.integrations.attack.loader import (
    AttackReference,
    get_attack_reference,
    reload_attack_reference,
    set_active_attack_snapshot,
)

router = APIRouter()


@router.get("/references/attack")
def list_attack_snapshots(
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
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


@router.get("/references/attack/search")
def search_attack_techniques(
    q: str = "",
    snapshot_id: str | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    if snapshot_id:
        snap = db.get(AttackSnapshot, snapshot_id)
        if not snap:
            raise HTTPException(status_code=404, detail="ATT&CK snapshot not found.")
        if getattr(snap, "payload_json", None):
            ref = AttackReference(data=snap.payload_json)
        else:
            ref = get_attack_reference()
    else:
        ref = get_attack_reference()

    hits = ref.search(query=q, limit=max(1, min(limit, 200)))
    return api_response([
        {
            "technique_id": t["id"],
            "name": t["name"],
            "tactic": (t.get("tactics") or [None])[0],
            "tactics": t.get("tactics") or [],
            "platforms": t.get("platforms") or [],
            "keywords": t.get("keywords") or [],
            "snapshot_version": ref.version,
            "deprecated": bool(t.get("deprecated", False)),
        }
        for t in hits
    ])


@router.get("/references/attack/{snapshot_id}")
def get_attack_snapshot(
    snapshot_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    s = db.get(AttackSnapshot, snapshot_id)
    if not s:
        raise HTTPException(status_code=404, detail="ATT&CK snapshot not found.")
    if getattr(s, "payload_json", None):
        ref = AttackReference(data=s.payload_json)
        techniques = list(ref.techniques.values())[:100]
    else:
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
def import_attack_snapshot(
    payload: AttackSnapshotImportRequest,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    if not payload.techniques and not payload.objects:
        raise HTTPException(status_code=400, detail="Provide at least one technique or STIX object.")
    existing = db.execute(select(AttackSnapshot).where(AttackSnapshot.version == payload.version)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail=f"ATT&CK snapshot version '{payload.version}' already exists.")

    doc: dict = {
        "version": payload.version,
        "domain": payload.domain,
        "source": payload.source,
    }
    if payload.objects:
        doc["objects"] = payload.objects
    else:
        doc["techniques"] = payload.techniques

    ref = AttackReference(data=doc)
    if not ref.loaded:
        raise HTTPException(status_code=400, detail=f"Invalid ATT&CK payload: {ref.error}")

    raw_json = json.dumps(doc, ensure_ascii=False, indent=2)
    snap_hash = sha256_text(raw_json)
    if payload.set_default:
        for other in db.execute(select(AttackSnapshot)).scalars().all():
            other.is_default = False
        set_active_attack_snapshot(doc, version=payload.version)

    snap = AttackSnapshot(
        domain=payload.domain,
        version=payload.version,
        source=payload.source,
        sha256=snap_hash,
        is_default=payload.set_default,
        object_count=len(ref.techniques),
        payload_json=doc,
    )
    db.add(snap)
    db.flush()
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="attack_snapshot_imported",
        entity_type="attack_snapshot",
        entity_id=snap.id,
        details={"version": payload.version, "count": len(ref.techniques), "sha256": snap_hash},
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
def activate_attack_snapshot(
    snapshot_id: str,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    s = db.get(AttackSnapshot, snapshot_id)
    if not s:
        raise HTTPException(status_code=404, detail="ATT&CK snapshot not found.")

    if getattr(s, "payload_json", None):
        ref = set_active_attack_snapshot(s.payload_json, version=s.version)
    else:
        ref = reload_attack_reference()

    for other in db.execute(select(AttackSnapshot)).scalars().all():
        other.is_default = (other.id == s.id)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="attack_snapshot_activated",
        entity_type="attack_snapshot",
        entity_id=s.id,
        details={"version": s.version, "active_techniques": len(ref.techniques)},
    ))
    db.commit()
    return api_response({
        "id": s.id,
        "version": s.version,
        "is_default": True,
        "active_technique_count": len(ref.techniques),
    })
