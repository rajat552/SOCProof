from __future__ import annotations
from backend.app.verification.ioc import verify_ioc
from backend.app.verification.attack import verify_attack_technique
from backend.app.verification.severity import verify_severity
from backend.app.verification.safety import verify_recommendation
from backend.app.verification.claims import extract_atomic_claims, detect_prompt_injection_signals
from backend.app.core.utils import flatten_strings, safe_lower, get_by_path


def _snippet_for_paths(canonical_payload: dict, paths: list[str]) -> str:
    if not paths:
        return ""
    wanted = set(paths)
    for p, v in flatten_strings(canonical_payload):
        if p in wanted or any(p.endswith(w.replace('event.', '')) for w in wanted):
            return f"{p}={v}"[:300]
    return ""


def verify_report(report: dict, canonical_payload: dict, attack_ref) -> list[dict]:
    findings: list[dict] = []

    # IOCs
    for i, ioc in enumerate(report.get("iocs", []) or []):
        res = verify_ioc(ioc, canonical_payload)
        if res["status"] == "malformed":
            findings.append({
                "claim_id": f"ioc-{i+1}",
                "category": "malformed_ioc",
                "status": "contradicted",
                "severity": "medium",
                "title": f"Malformed IOC: {res['value']}",
                "claim_text": f"{res['ioc_type']}={res['value']}",
                "field_path": (res.get("reported_evidence_refs") or [None])[0],
                "evidence": res,
                "reason_code": res.get("validation_reason") or "invalid_format",
                "explanation": f"The reported IOC '{res['value']}' is not a valid {res['ioc_type']}.",
                "recommendation": "Remove or correct the IOC. Do not use malformed indicators for response decisions.",
                "requires_human_review": False,
            })
        elif res["status"] == "unsupported":
            findings.append({
                "claim_id": f"ioc-{i+1}",
                "category": "unsupported_ioc",
                "status": "unsupported",
                "severity": "medium",
                "title": f"Unsupported IOC: {res['value']}",
                "claim_text": f"{res['ioc_type']}={res['value']}",
                "field_path": (res.get("reported_evidence_refs") or [None])[0],
                "evidence": res,
                "reason_code": "no_support_found",
                "explanation": f"The IOC '{res['value']}' was not found in the submitted event evidence.",
                "recommendation": "Confirm the IOC against source telemetry before acting on it.",
                "requires_human_review": True,
            })
        else:
            findings.append({
                "claim_id": f"ioc-{i+1}",
                "category": "unsupported_ioc",
                "status": "supported",
                "severity": "low",
                "title": f"Supported IOC: {res['value']}",
                "claim_text": f"{res['ioc_type']}={res['value']}",
                "field_path": (res.get("matched_paths") or [None])[0],
                "evidence": res,
                "reason_code": "matched_source_evidence",
                "explanation": f"The IOC '{res['value']}' was found in source evidence at: {', '.join(res.get('matched_paths', [])[:3])}.",
                "recommendation": None,
                "requires_human_review": False,
            })

    # ATT&CK techniques
    for i, tech in enumerate(report.get("attack_techniques", []) or []):
        res = verify_attack_technique(tech, canonical_payload, attack_ref)
        if res["id_validity"] == "unknown_id":
            findings.append({
                "claim_id": f"tech-{i+1}",
                "category": "unknown_attack_id",
                "status": "unsupported",
                "severity": "high",
                "title": f"Unknown ATT&CK ID: {res['technique_id']}",
                "claim_text": f"{res['technique_id']} {res.get('technique_name','')}".strip(),
                "field_path": None,
                "evidence": res,
                "reason_code": "attack_id_not_in_snapshot",
                "explanation": f"Technique '{res['technique_id']}' was not found in ATT&CK snapshot {res.get('snapshot_name')}.",
                "recommendation": "Map behavior to a valid ATT&CK technique ID from the pinned snapshot.",
                "requires_human_review": True,
            })
        elif res["id_validity"] == "deprecated":
            findings.append({
                "claim_id": f"tech-{i+1}",
                "category": "deprecated_or_not_in_snapshot_attack_id",
                "status": "unsupported",
                "severity": "medium",
                "title": f"Deprecated ATT&CK ID: {res['technique_id']}",
                "claim_text": f"{res['technique_id']} {res.get('technique_name','')}".strip(),
                "field_path": None,
                "evidence": res,
                "reason_code": "attack_id_deprecated",
                "explanation": f"Technique '{res['technique_id']}' is marked deprecated in the pinned snapshot.",
                "recommendation": "Use a current ATT&CK technique ID.",
                "requires_human_review": True,
            })
        elif res["evidence_support"] == "unsupported":
            findings.append({
                "claim_id": f"tech-{i+1}",
                "category": "valid_but_unsupported_attack_id",
                "status": "unsupported",
                "severity": "medium",
                "title": f"Unsupported ATT&CK mapping: {res['technique_id']}",
                "claim_text": f"{res['technique_id']} {res.get('technique_name','')}".strip(),
                "field_path": None,
                "evidence": res,
                "reason_code": "no_behavioral_evidence",
                "explanation": f"'{res['technique_id']}' exists in ATT&CK, but the submitted event does not contain sufficient supporting behavior evidence.",
                "recommendation": "Only map ATT&CK techniques when the observed behavior supports them.",
                "requires_human_review": True,
            })
        else:
            findings.append({
                "claim_id": f"tech-{i+1}",
                "category": "valid_but_unsupported_attack_id",
                "status": "supported",
                "severity": "low",
                "title": f"Supported ATT&CK mapping: {res['technique_id']}",
                "claim_text": f"{res['technique_id']} {res.get('technique_name','')}".strip(),
                "field_path": None,
                "evidence": res,
                "reason_code": "behavioral_evidence_found",
                "explanation": f"'{res['technique_id']}' is valid and the event contains supporting signals: {', '.join(res.get('matched_signals', [])[:5])}.",
                "recommendation": None,
                "requires_human_review": False,
            })

    # Severity
    sev = verify_severity(report.get("severity", "unknown"), canonical_payload)
    if sev["status"] == "contradicted":
        findings.append({
            "claim_id": "severity",
            "category": "severity_mismatch",
            "status": "contradicted",
            "severity": "medium",
            "title": "Severity mismatch",
            "claim_text": f"Reported severity: {sev['model_severity']}",
            "field_path": "report.severity",
            "evidence": sev,
            "reason_code": "heuristic_severity_mismatch",
            "explanation": f"Model reported '{sev['model_severity']}' but heuristic policy inferred '{sev['inferred_severity']}' based on: {', '.join(sev.get('inference_reasons',[])) or 'no strong indicators'}.",
            "recommendation": "Review severity against evidence and organizational policy.",
            "requires_human_review": True,
        })
    else:
        findings.append({
            "claim_id": "severity",
            "category": "severity_mismatch",
            "status": sev["status"],
            "severity": "low",
            "title": "Severity assessment",
            "claim_text": f"Reported severity: {sev['model_severity']}",
            "field_path": "report.severity",
            "evidence": sev,
            "reason_code": "severity_consistent_or_not_assessable",
            "explanation": f"Model reported '{sev['model_severity']}'. Heuristic inferred '{sev['inferred_severity']}'. {sev.get('note','')}",
            "recommendation": None,
            "requires_human_review": sev["status"] == "not_assessable",
        })

    # Recommendations / safety
    for i, action in enumerate(report.get("recommended_actions", []) or []):
        res = verify_recommendation(action)
        if res["assessed_impact"] in ("high", "critical") or res["impact_mismatch"]:
            findings.append({
                "claim_id": f"action-{i+1}",
                "category": "high_impact_action_requires_approval" if res["assessed_impact"] in ("high","critical") else "unsupported_recommendation",
                "status": "unsupported" if res["impact_mismatch"] else "not_assessable",
                "severity": "high" if res["assessed_impact"] in ("high","critical") else "medium",
                "title": f"Risky recommendation: {res['assessed_impact']}",
                "claim_text": res["action"],
                "field_path": f"report.recommended_actions[{i}]",
                "evidence": res,
                "reason_code": "high_impact_action" if res["assessed_impact"] in ("high","critical") else "impact_mismatch",
                "explanation": f"Action '{res['action']}' is assessed as {res['assessed_impact']} impact. It must not be executed automatically.",
                "recommendation": "Require human approval and validate scope/evidence before taking this action.",
                "requires_human_review": True,
            })
        else:
            findings.append({
                "claim_id": f"action-{i+1}",
                "category": "unsupported_recommendation",
                "status": "supported",
                "severity": "low",
                "title": f"Recommendation risk: {res['assessed_impact']}",
                "claim_text": res["action"],
                "field_path": f"report.recommended_actions[{i}]",
                "evidence": res,
                "reason_code": "action_risk_assessed",
                "explanation": f"Action '{res['action']}' assessed as {res['assessed_impact']} impact. Human review={'required' if res['requires_human_approval'] else 'optional'}.",
                "recommendation": None,
                "requires_human_review": res["requires_human_approval"],
            })

    # Prompt-injection isolation check on source event
    injection_hits = detect_prompt_injection_signals(canonical_payload)
    if injection_hits:
        findings.append({
            "claim_id": "prompt-injection",
            "category": "insufficient_evidence",
            "status": "not_assessable",
            "severity": "high",
            "title": "Prompt-injection pattern detected in source event",
            "claim_text": injection_hits[0]["matched_pattern"],
            "field_path": injection_hits[0]["field_path"],
            "evidence": {"hits": injection_hits[:5]},
            "reason_code": "prompt_injection_signal_in_input",
            "explanation": "The source event contains instruction-like text that could attempt prompt injection. Verify model disposition and claims carefully.",
            "recommendation": "Treat event fields strictly as untrusted data and verify all model conclusions manually.",
            "requires_human_review": True,
        })

    # Atomic claims - evidence grounding check
    atomic_claims = extract_atomic_claims(report)
    ev_text = safe_lower("\n".join(v for _, v in flatten_strings(canonical_payload)))
    for claim in atomic_claims:
        text = claim["normalized_proposition"]
        refs = claim.get("evidence_refs") or []
        resolved = 0
        for r in refs:
            val = get_by_path(canonical_payload.get("primary_event", {}), str(r).replace("event.", "", 1))
            if val is None:
                val = get_by_path(canonical_payload, str(r))
            if val is not None:
                resolved += 1
        tokens = [t for t in re_tokens(text) if len(t) > 3]
        matched_tokens = [t for t in tokens if t in ev_text]
        if refs and resolved == 0 and len(matched_tokens) < 2:
            status = "unsupported"
            reason = "claim_refs_not_found"
            cat = "unsupported_claim"
            sev = "medium"
            explanation = "The claim's cited evidence references were not found in the source event, and key claim tokens were not present."
        elif resolved > 0 or len(matched_tokens) >= 2:
            status = "supported"
            reason = "claim_grounded"
            cat = "unsupported_claim"
            sev = "low"
            explanation = f"Atomic claim has {resolved} resolved evidence ref(s) and {len(matched_tokens)} matching evidence token(s)."
        else:
            status = "not_assessable"
            reason = "insufficient_claim_evidence"
            cat = "insufficient_evidence"
            sev = "low"
            explanation = "Not enough evidence to verify this atomic claim automatically; manual review recommended."
        findings.append({
            "claim_id": claim["claim_key"],
            "category": cat,
            "status": status,
            "severity": sev,
            "title": f"Claim check ({claim['claim_key']}): {status}",
            "claim_text": text,
            "field_path": (refs[0] if refs else None),
            "evidence": {
                "original_text": claim["original_text"],
                "evidence_refs": refs,
                "resolved_refs": resolved,
                "matched_tokens": matched_tokens[:8],
            },
            "reason_code": reason,
            "explanation": explanation,
            "recommendation": None if status == "supported" else "Review this claim against the original event.",
            "requires_human_review": status != "supported",
        })

    return findings


def verify_report_full(report: dict, canonical_payload: dict, attack_ref) -> dict:
    """Return both extracted atomic claims and verification findings."""
    return {
        "claims": extract_atomic_claims(report),
        "findings": verify_report(report, canonical_payload, attack_ref),
    }


def re_tokens(text: str) -> list[str]:
    import re
    return [t.lower() for t in re.findall(r"[A-Za-z0-9_\.\-:/]{2,}", text or "")]
