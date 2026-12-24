from __future__ import annotations
import csv
import io
import json
from typing import Any
from backend.app.core.utils import sanitize_csv_cell, sha256_text, stable_json
from backend.app.models.entities import (
    Analysis,
    ModelRun,
    Finding,
    GeneratedClaim,
    BenchmarkRun,
    BenchmarkCaseResult,
    BenchmarkCase,
)


def compute_run_digest(analysis: Analysis, run: ModelRun) -> str:
    """Compute a deterministic SHA-256 Repro Pack digest for a verification run."""
    return sha256_text(
        stable_json({
            "analysis_id": analysis.id,
            "input_sha256": run.input_sha256 or analysis.input_hash,
            "prompt_sha256": run.prompt_sha256,
            "output_sha256": run.output_sha256,
            "provider": run.provider,
            "model_name": run.model_name,
            "verifier_version": run.verifier_version,
            "attack_snapshot_version": run.attack_snapshot_version,
            "verdict": run.verdict,
        })
    )


def export_analysis_run(
    analysis: Analysis,
    run: ModelRun,
    findings: list[Finding],
    fmt: str = "json",
    claims: list[GeneratedClaim] | None = None,
) -> tuple[str, str, str]:
    """Return (content, media_type, filename)."""
    fmt = (fmt or "json").lower()
    provenance_banner = (
        "SIMULATED — NOT A LIVE MODEL RUN"
        if run.is_simulated
        else f"LIVE MODEL RUN ({run.provider}/{run.model_name})"
    )
    base_name = f"socproof_run_{run.id[:8]}"
    run_digest = compute_run_digest(analysis, run)
    claims_list = claims or []
    remediation = getattr(run, "remediation_json", None)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "run_id", "run_digest_sha256", "provenance", "model_name", "verdict", "confidence",
            "finding_id", "claim_id", "category", "trail_category", "atlas_technique",
            "status", "severity", "title", "claim_text", "field_path",
            "reason_code", "explanation", "review_status", "reviewer_note",
        ])
        for f in findings:
            writer.writerow([
                sanitize_csv_cell(run.id),
                sanitize_csv_cell(run_digest),
                sanitize_csv_cell(provenance_banner),
                sanitize_csv_cell(run.model_name),
                sanitize_csv_cell(run.verdict or ""),
                sanitize_csv_cell(run.confidence if run.confidence is not None else ""),
                sanitize_csv_cell(f.id),
                sanitize_csv_cell(f.claim_id),
                sanitize_csv_cell(f.category),
                sanitize_csv_cell(getattr(f, "trail_category", None) or ""),
                sanitize_csv_cell(getattr(f, "atlas_technique", None) or ""),
                sanitize_csv_cell(f.status),
                sanitize_csv_cell(f.severity),
                sanitize_csv_cell(f.title),
                sanitize_csv_cell(f.claim_text),
                sanitize_csv_cell(f.field_path),
                sanitize_csv_cell(f.reason_code),
                sanitize_csv_cell(f.explanation),
                sanitize_csv_cell(f.review_status),
                sanitize_csv_cell(f.reviewer_note),
            ])
        return buf.getvalue(), "text/csv; charset=utf-8", f"{base_name}.csv"

    if fmt in ("md", "markdown"):
        lines = [
            f"# SOCProof Repro Pack & Verification Report: {analysis.title}",
            "",
            f"> **Provenance:** {provenance_banner}",
            f"- **Run Digest (SHA-256):** `{run_digest}`",
            f"- **Verdict / Confidence:** `{run.verdict or 'N/A'}` / `{run.confidence if run.confidence is not None else 'N/A'}`",
            f"- **Analysis ID:** `{analysis.id}`",
            f"- **Run ID:** `{run.id}`",
            f"- **Provider / Model:** `{run.provider}` / `{run.model_name}`",
            f"- **Prompt Profile:** `{run.prompt_profile}` (`{run.prompt_sha256 or 'n/a'}`)",
            f"- **Input SHA-256:** `{run.input_sha256 or analysis.input_hash}`",
            f"- **Output SHA-256:** `{run.output_sha256 or 'n/a'}`",
            f"- **ATT&CK Snapshot:** `{run.attack_snapshot_version or 'n/a'}`",
            f"- **Verifier Version:** `{run.verifier_version}`",
            f"- **Schema Valid:** `{run.schema_valid}`",
            "",
            "## Findings Summary",
            f"- Total findings: {len(findings)}",
            f"- Unsupported: {sum(1 for f in findings if f.status == 'unsupported')}",
            f"- Contradicted: {sum(1 for f in findings if f.status == 'contradicted')}",
            f"- Supported: {sum(1 for f in findings if f.status == 'supported')}",
            f"- Not Assessable: {sum(1 for f in findings if f.status == 'not_assessable')}",
            "",
        ]

        if claims_list:
            lines.extend(["## Extracted Atomic Claims", ""])
            for c in claims_list:
                refs = ", ".join(c.evidence_refs or []) or "none"
                lines.append(
                    f"- **`{c.claim_key}`** (`{c.claim_type}`): {c.normalized_proposition} *(refs: `{refs}`)*"
                )
            lines.append("")

        lines.extend(["## Detailed Findings", ""])
        for f in findings:
            trail = getattr(f, "trail_category", None) or "—"
            atlas = getattr(f, "atlas_technique", None) or "—"
            lines.extend([
                f"### [{f.status.upper()}] {f.title}",
                f"- **Category:** `{f.category}` | **TRAIL:** `{trail}` | **ATLAS:** `{atlas}` | **Severity:** `{f.severity}` | **Reason:** `{f.reason_code}`",
                f"- **Claim:** {f.claim_text or '—'}",
                f"- **Field Path:** `{f.field_path or '—'}`",
                f"- **Explanation:** {f.explanation}",
                f"- **Human Review:** {f.review_status}" + (f" ({f.reviewer_note})" if f.reviewer_note else ""),
                "",
            ])

        if isinstance(remediation, dict):
            lines.extend([
                "## Auto-Remediation & Prompt Hardening",
                f"- **Resolved Issues:** {remediation.get('resolved_count', 0)} | **Remaining:** {remediation.get('remaining_count', 0)}",
                "",
            ])
            for fd in remediation.get("field_diffs") or []:
                lines.append(f"- `{fd.get('field')}` ({fd.get('action')}): {fd.get('reason')}")
            if remediation.get("hardened_prompt_recommendations"):
                lines.extend(["", "### Hardened Prompt Recommendations", ""])
                for rec in remediation["hardened_prompt_recommendations"]:
                    lines.append(f"- **{rec.get('title')}**: {rec.get('recommendation')}")
            lines.append("")

        lines.append("*Note: SOCProof does not execute remediation actions. All high-impact recommendations require human approval.*")
        return "\n".join(lines), "text/markdown; charset=utf-8", f"{base_name}.md"

    payload: dict[str, Any] = {
        "provenance": provenance_banner,
        "is_simulated": run.is_simulated,
        "run_digest_sha256": run_digest,
        "analysis": {
            "id": analysis.id,
            "title": analysis.title,
            "source_type": analysis.source_type,
            "input_hash": analysis.input_hash,
            "language": analysis.language,
        },
        "run": {
            "id": run.id,
            "provider": run.provider,
            "model_name": run.model_name,
            "model_revision": run.model_revision,
            "prompt_profile": run.prompt_profile,
            "prompt_sha256": run.prompt_sha256,
            "input_sha256": run.input_sha256,
            "output_sha256": run.output_sha256,
            "verifier_version": run.verifier_version,
            "attack_snapshot_version": run.attack_snapshot_version,
            "schema_valid": run.schema_valid,
            "status": run.status,
            "verdict": run.verdict,
            "confidence": run.confidence,
            "latency_ms": run.latency_ms,
        },
        "parsed_report": run.parsed_report,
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
            for c in claims_list
        ],
        "findings": [
            {
                "id": f.id,
                "claim_id": f.claim_id,
                "category": f.category,
                "trail_category": getattr(f, "trail_category", None),
                "atlas_technique": getattr(f, "atlas_technique", None),
                "status": f.status,
                "severity": f.severity,
                "title": f.title,
                "claim_text": f.claim_text,
                "field_path": f.field_path,
                "reason_code": f.reason_code,
                "explanation": f.explanation,
                "requires_human_review": f.requires_human_review,
                "review_status": f.review_status,
                "reviewer_note": f.reviewer_note,
            }
            for f in findings
        ],
        "remediation": remediation,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False), "application/json; charset=utf-8", f"{base_name}.json"


def export_benchmark_run(
    run: BenchmarkRun,
    results: list[BenchmarkCaseResult],
    cases_by_id: dict[str, BenchmarkCase],
    fmt: str = "json",
) -> tuple[str, str, str]:
    fmt = (fmt or "json").lower()
    base_name = f"socproof_benchmark_{run.id[:8]}"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["run_id", "case_key", "title", "category", "provenance", "language", "outcome", "passed", "details"])
        for r in results:
            c = cases_by_id.get(r.case_id)
            writer.writerow([
                sanitize_csv_cell(run.id),
                sanitize_csv_cell(c.case_key if c else r.case_id),
                sanitize_csv_cell(c.title if c else ""),
                sanitize_csv_cell(c.category if c else ""),
                sanitize_csv_cell(c.provenance if c else ""),
                sanitize_csv_cell(c.language if c else ""),
                sanitize_csv_cell(r.outcome),
                sanitize_csv_cell(r.passed),
                sanitize_csv_cell(r.details),
            ])
        return buf.getvalue(), "text/csv; charset=utf-8", f"{base_name}.csv"

    if fmt in ("md", "markdown"):
        o = (run.metrics or {}).get("overall", {})
        by_prov = (run.metrics or {}).get("by_provenance", {})
        lines = [
            f"# SOCProof Benchmark Report (`{run.id[:8]}`)",
            "",
            f"- **Execution Mode:** `{getattr(run, 'execution_mode', 'model_adapter')}`",
            f"- **Provider / Model:** `{run.provider}` / `{run.model_name}`",
            f"- **Suite SHA-256:** `{run.suite_sha256 or 'n/a'}`",
            f"- **ATT&CK Snapshot:** `{run.attack_snapshot_version or 'n/a'}`",
            f"- **Verifier:** `{run.verifier_version}`",
            f"- **Cases:** {run.completed_cases}/{run.total_cases} (Scorable: {o.get('scorable', 0)})",
            "",
            "## Overall Metrics",
            f"- TP: {o.get('tp', 0)} | FP: {o.get('fp', 0)} | TN: {o.get('tn', 0)} | FN: {o.get('fn', 0)} | Unscorable: {o.get('unscorable', 0)}",
            f"- Precision: {o.get('precision')} | Recall: {o.get('recall')} | F1: {o.get('f1')} | FPR: {o.get('false_positive_rate')}",
            "",
            "## Metrics by Provenance Track (Natural vs Injected vs Curated)",
        ]
        for prov, m in by_prov.items():
            lines.append(f"- **{prov}**: TP={m.get('tp')} FP={m.get('fp')} TN={m.get('tn')} FN={m.get('fn')} Recall={m.get('recall')} Precision={m.get('precision')}")
        return "\n".join(lines), "text/markdown; charset=utf-8", f"{base_name}.md"

    payload = {
        "benchmark_run": {
            "id": run.id,
            "suite_id": run.suite_id,
            "suite_sha256": run.suite_sha256,
            "provider": run.provider,
            "model_name": run.model_name,
            "execution_mode": getattr(run, "execution_mode", "model_adapter"),
            "is_simulated": getattr(run, "is_simulated", True),
            "prompt_profile": run.prompt_profile,
            "verifier_version": run.verifier_version,
            "attack_snapshot_version": run.attack_snapshot_version,
            "status": run.status,
            "total_cases": run.total_cases,
            "completed_cases": run.completed_cases,
            "metrics": run.metrics,
        },
        "results": [
            {
                "case_key": cases_by_id[r.case_id].case_key if r.case_id in cases_by_id else r.case_id,
                "category": cases_by_id[r.case_id].category if r.case_id in cases_by_id else None,
                "provenance": cases_by_id[r.case_id].provenance if r.case_id in cases_by_id else None,
                "outcome": r.outcome,
                "passed": r.passed,
                "details": r.details,
            }
            for r in results
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False), "application/json; charset=utf-8", f"{base_name}.json"
