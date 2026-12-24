from __future__ import annotations
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select, desc, func
from backend.app.core.db import get_db
from backend.app.core.errors import api_response
from backend.app.core.utils import sha256_text, stable_json
from backend.app.models.entities import BenchmarkSuite, BenchmarkCase, AuditEvent
from backend.app.schemas.common import BlindDatasetImportRequest
from backend.app.services.auth import require_user_if_enabled
from backend.app.services.benchmarks import compute_suite_sha256
from backend.app.evaluation.datasets import (
    DEFAULT_BLIND_SAMPLE_PATH,
    load_blind_eval_sample,
    inspect_dataset_quality,
)

router = APIRouter()

BLIND_DATASET_ID = "blind-eval-sample"


def _blind_summary() -> dict[str, Any]:
    cases = load_blind_eval_sample(limit=30)
    langs = sorted({str(c.get("language") or "en") for c in cases})
    sha = sha256_text(DEFAULT_BLIND_SAMPLE_PATH.read_text(encoding="utf-8-sig")) if DEFAULT_BLIND_SAMPLE_PATH.exists() else ""
    return {
        "id": BLIND_DATASET_ID,
        "name": "SOCProof Blind Eval Sample (30 cases)",
        "description": "30 diverse blind SOC alert cases (true_positive, benign_positive, false_positive, insufficient_evidence, out_of_scope) extracted from eval_249_blind.jsonl.",
        "source": str(DEFAULT_BLIND_SAMPLE_PATH.name),
        "record_count": len(cases),
        "provenance": "natural",
        "languages": langs,
        "is_blind": True,
        "sha256": sha,
    }


@router.get("/datasets")
def list_datasets(
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    datasets: list[dict[str, Any]] = []
    if DEFAULT_BLIND_SAMPLE_PATH.exists():
        datasets.append(_blind_summary())

    suites = db.execute(select(BenchmarkSuite).order_by(desc(BenchmarkSuite.created_at))).scalars().all()
    for s in suites:
        cases = db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == s.id)).scalars().all()
        langs = sorted({str(c.language or "en") for c in cases}) or ["en"]
        datasets.append({
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "source": s.dataset_source or "benchmark_suite",
            "record_count": len(cases),
            "provenance": getattr(s, "provenance_class", "mixed"),
            "languages": langs,
            "is_blind": "blind" in s.name.lower(),
            "sha256": s.suite_sha256,
        })
    return api_response(datasets)


@router.get("/datasets/{dataset_id}")
def inspect_dataset(
    dataset_id: str,
    db: Session = Depends(get_db),
    _user: dict = Depends(require_user_if_enabled),
):
    if dataset_id == BLIND_DATASET_ID:
        if not DEFAULT_BLIND_SAMPLE_PATH.exists():
            raise HTTPException(status_code=404, detail="Blind eval sample dataset file not found.")
        cases = load_blind_eval_sample(limit=30)
        summary = _blind_summary()
        quality = inspect_dataset_quality(cases)
        cat_counts: dict[str, int] = {}
        schema_fields: set[str] = set()
        for c in cases:
            cat = str(c.get("category") or "unknown")
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
            if isinstance(c.get("input_event"), dict):
                schema_fields.update(c["input_event"].keys())
        return api_response({
            **summary,
            "samples": cases[:15],
            "schema_fields": sorted(schema_fields),
            "category_counts": cat_counts,
            "quality": quality,
            "quality_audit": quality,
        })

    suite = db.get(BenchmarkSuite, dataset_id)
    if not suite:
        raise HTTPException(status_code=404, detail="Dataset not found.")
    cases = db.execute(
        select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id).order_by(BenchmarkCase.case_key)
    ).scalars().all()
    case_dicts = [
        {
            "case_key": c.case_key,
            "title": c.title,
            "category": c.category,
            "provenance": c.provenance,
            "case_kind": getattr(c, "case_kind", "natural"),
            "language": c.language,
            "input_event": c.input_event,
            "expected": c.expected,
        }
        for c in cases
    ]
    quality = inspect_dataset_quality(case_dicts)
    cat_counts = {}
    schema_fields = set()
    for c in case_dicts:
        cat = str(c.get("category") or "unknown")
        cat_counts[cat] = cat_counts.get(cat, 0) + 1
        if isinstance(c.get("input_event"), dict):
            schema_fields.update(c["input_event"].keys())

    return api_response({
        "id": suite.id,
        "name": suite.name,
        "description": suite.description,
        "source": suite.dataset_source or "benchmark_suite",
        "record_count": len(case_dicts),
        "provenance": getattr(suite, "provenance_class", "mixed"),
        "languages": sorted({str(c["language"] or "en") for c in case_dicts}) or ["en"],
        "is_blind": "blind" in suite.name.lower(),
        "sha256": suite.suite_sha256,
        "samples": case_dicts[:15],
        "schema_fields": sorted(schema_fields),
        "category_counts": cat_counts,
        "quality": quality,
        "quality_audit": quality,
    })


@router.post("/datasets/blind/import")
def import_blind_dataset(
    payload: BlindDatasetImportRequest | None = None,
    db: Session = Depends(get_db),
    user: dict = Depends(require_user_if_enabled),
):
    req = payload or BlindDatasetImportRequest()
    try:
        cases = load_blind_eval_sample(limit=req.limit)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    quality = inspect_dataset_quality(cases)
    base_name = (req.name or f"SOCProof Blind Eval Import ({len(cases)} cases)").strip()
    existing_count = db.execute(
        select(func.count()).select_from(BenchmarkSuite).where(BenchmarkSuite.name.like(f"{base_name}%"))
    ).scalar() or 0
    suite_name = base_name if existing_count == 0 else f"{base_name} #{existing_count + 1}"

    suite = BenchmarkSuite(
        name=suite_name,
        description="Imported blind SOC alert evaluation suite from eval_blind_sample.jsonl.",
        version="1.0",
        provenance_class="natural",
        dataset_source="data/benchmarks/eval_blind_sample.jsonl",
        license="MIT",
        frozen=True,
    )
    db.add(suite)
    db.flush()

    objs: list[BenchmarkCase] = []
    for bc in cases:
        obj = BenchmarkCase(
            suite_id=suite.id,
            case_key=bc["case_key"],
            title=bc["title"],
            category=bc["category"],
            provenance=bc["provenance"],
            case_kind=bc["case_kind"],
            language=bc["language"],
            input_event=bc["input_event"],
            injected_report=bc.get("injected_report"),
            expected=bc["expected"],
            notes=bc.get("notes"),
        )
        db.add(obj)
        objs.append(obj)
    db.flush()
    suite.suite_sha256 = compute_suite_sha256(objs)
    db.add(AuditEvent(
        actor=user.get("display_name", "local-analyst"),
        action="blind_dataset_imported",
        entity_type="benchmark_suite",
        entity_id=suite.id,
        details={"imported_count": len(objs), "suite_sha256": suite.suite_sha256},
    ))
    db.commit()
    db.refresh(suite)
    return api_response({
        "suite_id": suite.id,
        "name": suite.name,
        "case_count": len(objs),
        "imported": len(objs),
        "imported_count": len(objs),
        "suite_sha256": suite.suite_sha256,
        "quality": quality,
        "quality_audit": quality,
    })
