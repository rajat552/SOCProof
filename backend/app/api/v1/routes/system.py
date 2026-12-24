from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from backend.app.core.db import get_db
from backend.app.core.config import settings
from backend.app.core.errors import api_response
from backend.app.integrations.attack.loader import get_attack_reference
from backend.app.integrations.models.adapter import list_configured_models, test_model_connection
from backend.app.schemas.common import ModelConnectionTestRequest
from backend.app.services.auth import require_user_if_enabled

router = APIRouter()


@router.get("/health/live")
def health_live():
    return api_response({"status": "alive", "app": settings.app_name})


@router.get("/health/ready")
@router.get("/health")
def health(db: Session = Depends(get_db)):
    db_ok = False
    db_error = None
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception as e:
        db_error = str(e)[:200]
    attack = get_attack_reference()
    live_configured = bool(settings.model_provider != "mock" and settings.model_base_url and settings.model_api_key)
    return api_response({
        "status": "ok" if db_ok else "degraded",
        "app": settings.app_name,
        "env": settings.app_env,
        "database": {"ok": db_ok, "error": db_error},
        "model_provider": {
            "configured_provider": settings.model_provider,
            "model_name": settings.model_name,
            "live_configured": live_configured,
            "mode": "live" if live_configured else "mock",
        },
        "attack_snapshot": {
            "loaded": attack.loaded,
            "version": attack.version,
            "sha256": attack.sha256,
            "path": str(attack.path),
            "technique_count": len(attack.techniques),
            "error": attack.error,
        },
        "auth_enabled": settings.auth_enabled,
    })


@router.get("/config")
@router.get("/system/capabilities")
def config():
    live_configured = bool(settings.model_provider != "mock" and settings.model_base_url and settings.model_api_key)
    return api_response({
        "app_name": settings.app_name,
        "env": settings.app_env,
        "provider": settings.model_provider,
        "model_name": settings.model_name,
        "live_configured": live_configured,
        "auth_enabled": settings.auth_enabled,
        "max_upload_bytes": settings.max_upload_bytes,
        "max_jsonl_records": settings.max_jsonl_records,
        "max_json_depth": settings.max_json_depth,
        "raw_event_retention_days": settings.raw_event_retention_days,
    })


@router.get("/models")
def get_models():
    return api_response(list_configured_models())


@router.post("/system/models/test")
async def test_system_model_connection(
    payload: ModelConnectionTestRequest,
    _user: dict = Depends(require_user_if_enabled),
):
    res = await test_model_connection(
        provider=payload.provider,
        model_name=payload.model_name,
        base_url=payload.base_url,
        api_key=payload.api_key,
        timeout_seconds=payload.timeout_seconds,
    )
    message = (
        f"Connected to {res.get('provider')}/{res.get('model_name')} ({res.get('status')})."
        if res.get("ok")
        else (res.get("error") or "Model connection failed.")
    )
    return api_response({**res, "message": message})
