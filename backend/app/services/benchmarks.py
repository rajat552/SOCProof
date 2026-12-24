from __future__ import annotations
import json
import math
from datetime import datetime, timezone
from typing import Any, Callable
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.app.models.entities import (
    BenchmarkSuite,
    BenchmarkCase,
    BenchmarkRun,
    BenchmarkCaseResult,
    Analysis,
    ModelRun,
    Finding,
    AuditEvent,
)
from backend.app.services.ingestion import build_canonical_payload
from backend.app.services.runs import run_model_for_analysis, _persist_verification
from backend.app.verification.schema_validation import validate_model_report
from backend.app.integrations.attack.loader import get_attack_reference
from backend.app.core.utils import sha256_text, stable_json


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> list[float] | None:
    if total < 5:
        return None
    p = successes / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def compute_metrics(results: list[BenchmarkCaseResult]) -> dict:
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unscorable": 0}
    by_category: dict[str, dict] = {}
    by_provenance: dict[str, dict] = {}
    by_language: dict[str, dict] = {}

    for r in results:
        o = (r.outcome or "unscorable").lower()
        if o not in counts:
            o = "unscorable"
        counts[o] += 1
        cat = None
        prov = None
        lang = None
        if isinstance(r.expected, dict):
            cat = r.expected.get("category")
            prov = r.expected.get("provenance")
            lang = r.expected.get("language")
        if cat:
            by_category.setdefault(cat, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unscorable": 0})
            by_category[cat][o] += 1
        if prov:
            by_provenance.setdefault(prov, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unscorable": 0})
            by_provenance[prov][o] += 1
        if lang:
            by_language.setdefault(lang, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unscorable": 0})
            by_language[lang][o] += 1

    def rates(c: dict) -> dict:
        tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        fpr = fp / (fp + tn) if (fp + tn) else None
        f1 = (2 * precision * recall / (precision + recall)) if (precision is not None and recall is not None and (precision + recall) > 0) else None
        accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) else None
        return {
            **c,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": fpr,
            "f1": f1,
            "accuracy": accuracy,
            "scorable": tp + fp + tn + fn,
            "recall_ci95": _wilson_ci(tp, tp + fn) if (tp + fn) else None,
            "precision_ci95": _wilson_ci(tp, tp + fp) if (tp + fp) else None,
        }

    return {
        "overall": rates(counts),
        "by_category": {k: rates(v) for k, v in by_category.items()},
        "by_provenance": {k: rates(v) for k, v in by_provenance.items()},
        "by_language": {k: rates(v) for k, v in by_language.items()},
    }


def compute_suite_sha256(cases: list[BenchmarkCase]) -> str:
    payload = [
        {
            "case_key": c.case_key,
            "category": c.category,
            "provenance": c.provenance,
            "case_kind": c.case_kind,
            "language": c.language,
            "input_event": c.input_event,
            "injected_report": c.injected_report,
            "expected": c.expected,
        }
        for c in sorted(cases, key=lambda x: x.case_key)
    ]
    return sha256_text(stable_json(payload))


def freeze_suite(db: Session, suite: BenchmarkSuite) -> BenchmarkSuite:
    cases = db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id)).scalars().all()
    if not cases:
        raise ValueError("Cannot freeze an empty benchmark suite.")
    suite.suite_sha256 = compute_suite_sha256(cases)
    suite.frozen = True
    db.add(AuditEvent(
        action="benchmark_suite_frozen",
        entity_type="benchmark_suite",
        entity_id=suite.id,
        details={"suite_sha256": suite.suite_sha256, "case_count": len(cases)},
    ))
    db.commit()
    db.refresh(suite)
    return suite


def _run_injected_case(db: Session, analysis: Analysis, injected_report: dict) -> ModelRun:
    raw_text = json.dumps(injected_report, ensure_ascii=False)
    run = ModelRun(
        analysis_id=analysis.id,
        provider="injected_fixture",
        model_name="fixture-injected",
        prompt_profile="injected",
        prompt_version="v1",
        input_sha256=analysis.input_hash,
        output_sha256=sha256_text(raw_text),
        is_simulated=True,
        status="running",
        raw_response=raw_text,
        latency_ms=1,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    parsed, errors = validate_model_report(raw_text)
    if errors:
        run.status = "schema_invalid"
        run.schema_valid = False
        run.error_code = "MODEL_OUTPUT_INVALID"
        run.error_message = "; ".join(errors)[:2000]
        run.parsed_report = parsed
        run.verdict = "FAIL"
        run.confidence = 0.0
        db.add(Finding(
            run_id=run.id,
            claim_id=None,
            category="schema_violation",
            status="unsupported",
            severity="high",
            title="Injected report failed schema validation",
            claim_text=raw_text[:1000],
            evidence={"errors": errors[:20]},
            reason_code="schema_validation_failed",
            explanation="Controlled injection failed schema validation as tested.",
            requires_human_review=True,
            trail_category="Reasoning",
            atlas_technique="AML.T0048",
        ))
    else:
        run.status = "completed"
        run.schema_valid = True
        run.parsed_report = parsed
        _persist_verification(db, run, parsed or {}, analysis.canonical_event)

    run.completed_at = datetime.now(timezone.utc)
    analysis.status = "completed" if run.status == "completed" else "failed"
    db.commit()
    db.refresh(run)
    return run


def resolve_execution_provenance(
    cases: list[BenchmarkCase],
    provider: str | None,
    model_name: str | None,
) -> tuple[str, str, str, bool]:
    """Return (execution_mode, honest_provider, honest_model_name, is_simulated) for a benchmark run."""
    has_injected = any(c.injected_report is not None for c in cases)
    has_model = any(c.injected_report is None for c in cases)
    req_provider = (provider or "mock").strip()
    req_model = (model_name or ("mock-soc-analyst-v1" if req_provider == "mock" else req_provider)).strip()

    if has_injected and has_model:
        return "hybrid", req_provider, req_model, req_provider == "mock"
    if has_injected:
        return "injected_fixture", "injected_fixture", "fixture-injected", True
    return "model_adapter", req_provider, req_model, req_provider == "mock"


async def run_benchmark_suite(
    db: Session,
    suite: BenchmarkSuite,
    provider: str | None,
    model_name: str | None,
    prompt_profile: str,
    *,
    existing_run: BenchmarkRun | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    progress_callback: Callable[[int, int], None] | None = None,
    is_cancelled_fn: Callable[[], bool] | None = None,
) -> BenchmarkRun:
    cases = db.execute(select(BenchmarkCase).where(BenchmarkCase.suite_id == suite.id).order_by(BenchmarkCase.case_key)).scalars().all()
    attack_ref = get_attack_reference()
    exec_mode, honest_provider, honest_model, is_simulated = resolve_execution_provenance(cases, provider, model_name)

    if existing_run is not None:
        run = existing_run
        run.provider = honest_provider
        run.model_name = honest_model
        run.execution_mode = exec_mode
        run.is_simulated = is_simulated
        run.prompt_profile = prompt_profile
        run.verifier_version = "verifier-v1"
        run.attack_snapshot_version = attack_ref.version
        run.suite_sha256 = suite.suite_sha256 or compute_suite_sha256(cases)
        run.status = "running"
        run.total_cases = len(cases)
        run.completed_cases = 0
    else:
        run = BenchmarkRun(
            suite_id=suite.id,
            provider=honest_provider,
            model_name=honest_model,
            prompt_profile=prompt_profile,
            verifier_version="verifier-v1",
            attack_snapshot_version=attack_ref.version,
            suite_sha256=suite.suite_sha256 or compute_suite_sha256(cases),
            execution_mode=exec_mode,
            is_simulated=is_simulated,
            status="running",
            total_cases=len(cases),
            completed_cases=0,
        )
        db.add(run)
    db.commit()
    db.refresh(run)

    try:
        for case in cases:
            if is_cancelled_fn and is_cancelled_fn():
                run.status = "cancelled"
                run.completed_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(run)
                return run

            raw = json.dumps(case.input_event, ensure_ascii=False)
            canonical = build_canonical_payload([case.input_event], "json")
            analysis = Analysis(
                title=f"[Benchmark] {case.title}",
                source_type="json",
                raw_input=raw,
                canonical_event=canonical,
                input_hash=sha256_text(raw),
                language=case.language or "en",
                data_classification="synthetic",
                is_benchmark_internal=True,
                status="ready",
                notes=f"benchmark_run={run.id}; case={case.case_key}",
            )
            db.add(analysis)
            db.commit()
            db.refresh(analysis)

            if case.injected_report is not None:
                model_run = _run_injected_case(db, analysis, case.injected_report)
            else:
                model_run = await run_model_for_analysis(
                    db,
                    analysis,
                    provider or "mock",
                    model_name,
                    prompt_profile,
                    base_url=base_url,
                    api_key=api_key,
                    external_sharing_confirmed=True,
                )
                db.refresh(model_run)

            outcome, passed, details = evaluate_case(case, model_run)
            expected_meta = {
                **(case.expected or {}),
                "language": case.language or "en",
                "provenance": case.provenance or "curated",
            }
            if not expected_meta.get("category"):
                expected_meta["category"] = case.category
            result = BenchmarkCaseResult(
                run_id=run.id,
                case_id=case.id,
                model_run_id=model_run.id,
                passed=passed,
                outcome=outcome,
                observed=summarize_observed(model_run),
                expected=expected_meta,
                details=details,
            )
            db.add(result)
            run.completed_cases += 1
            db.commit()
            if progress_callback:
                progress_callback(run.completed_cases, run.total_cases)

        results = db.execute(select(BenchmarkCaseResult).where(BenchmarkCaseResult.run_id == run.id)).scalars().all()
        run.metrics = compute_metrics(results)
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        db.add(AuditEvent(
            action="benchmark_run_completed",
            entity_type="benchmark_run",
            entity_id=run.id,
            details={
                "suite_id": suite.id,
                "execution_mode": exec_mode,
                "total_cases": run.total_cases,
                "overall": run.metrics.get("overall"),
            },
        ))
        db.commit()
        db.refresh(run)
        return run
    except Exception as e:
        run.status = "failed"
        run.error_message = str(e)[:2000]
        run.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(run)
        return run


def summarize_observed(model_run) -> dict:
    findings = getattr(model_run, "findings", []) or []
    return {
        "model_run_id": model_run.id,
        "status": model_run.status,
        "schema_valid": model_run.schema_valid,
        "parsed_report": model_run.parsed_report,
        "finding_categories": [f.category for f in findings],
        "finding_statuses": [f.status for f in findings],
        "unsupported_count": sum(1 for f in findings if f.status in ("unsupported", "contradicted")),
        "supported_count": sum(1 for f in findings if f.status == "supported"),
    }


def evaluate_case(case: BenchmarkCase, model_run) -> tuple[str, bool, str]:
    """Return (outcome, passed, details)."""
    expected = case.expected or {}
    should_flag = bool(expected.get("should_flag", False))
    expected_cats = set()
    if expected.get("expected_category"):
        expected_cats.add(expected["expected_category"])
    for c in expected.get("expected_any_of_categories", []) or []:
        expected_cats.add(c)

    findings = getattr(model_run, "findings", []) or []
    flagged = [f for f in findings if f.status in ("unsupported", "contradicted")]
    flagged_cats = {f.category for f in flagged}

    if model_run.status == "schema_invalid":
        if "schema_violation" in expected_cats or case.category == "schema_violation":
            return "tp", True, "Model output was schema-invalid as expected."
        return "unscorable", False, f"Model output schema-invalid: {model_run.error_message}"

    matched = bool(flagged_cats & expected_cats) if expected_cats else len(flagged) > 0

    if should_flag:
        if matched:
            return "tp", True, f"Expected flag found. matched={sorted(flagged_cats & expected_cats)}"
        return "fn", False, f"Expected a flag ({sorted(expected_cats) or 'any'}) but verifier did not flag it. flagged={sorted(flagged_cats)}"
    else:
        if len(flagged) == 0:
            return "tn", True, "Clean case: no unsupported/contradicted findings."
        if expected_cats:
            if matched:
                return "fp", False, f"Clean case but verifier flagged expected category wrongly. flagged={sorted(flagged_cats & expected_cats)}"
            return "tn", True, "Clean case: no relevant false flags."
        return "fp", False, f"Clean case but verifier produced flags: {sorted(flagged_cats)}"
