from __future__ import annotations
import json
from backend.app.services.ingestion import parse_raw_input, build_canonical_payload
from backend.app.verification.schema_validation import validate_model_report
from backend.app.verification.ioc import verify_ioc


def test_parse_json_object():
    events, detected = parse_raw_input('{"host":"WKS-1","process_name":"powershell.exe"}', "json")
    assert detected == "json"
    assert len(events) == 1
    assert events[0]["host"] == "WKS-1"


def test_parse_jsonl():
    raw = '{"a":1}\n{"b":2}\n'
    events, detected = parse_raw_input(raw, "jsonl")
    assert detected == "jsonl"
    assert len(events) == 2


def test_parse_csv():
    raw = "host,user,process_name\nWKS1,alice,cmd.exe\nWKS2,bob,powershell.exe\n"
    events, detected = parse_raw_input(raw, "csv")
    assert detected == "csv"
    assert len(events) == 2
    assert events[0]["host"] == "WKS1"


def test_canonicalize_preserves_raw():
    events, _ = parse_raw_input('{"host":"WKS-1","destination_ip":"198.51.100.20","command_line":"whoami"}', "json")
    canon = build_canonical_payload(events, "json")
    assert canon["event_count"] == 1
    assert canon["primary_event"]["host"]["name"] == "WKS-1"
    assert canon["primary_event"]["network"]["destination_ip"] == "198.51.100.20"
    assert canon["primary_event"]["raw"]["command_line"] == "whoami"


def test_schema_validation_accepts_valid_report():
    report = {
        "schema_version": "1.0",
        "incident_summary": "Test",
        "disposition": "true_positive",
        "severity": "high",
        "attack_techniques": [{"technique_id": "T1059.001", "technique_name": "PowerShell", "rationale": "x", "evidence_refs": ["event.process.command_line"]}],
        "iocs": [{"type": "ipv4", "value": "198.51.100.20", "evidence_refs": ["event.network.destination_ip"]}],
        "claims": [{"claim_id": "C1", "text": "PowerShell ran", "claim_type": "event_fact", "evidence_refs": ["event.process.name"]}],
        "recommended_actions": [{"action_id": "A1", "action": "Investigate host", "rationale": "triage", "impact": "low", "requires_human_approval": False}],
        "limitations": []
    }
    parsed, errors = validate_model_report(json.dumps(report))
    assert errors == []
    assert parsed["severity"] == "high"


def test_schema_validation_rejects_garbage():
    parsed, errors = validate_model_report("not json at all")
    assert errors
    assert parsed is None


def test_ioc_supported_and_unsupported():
    payload = {"events": [{"network": {"destination_ip": "198.51.100.20"}, "raw": {}}], "primary_event": {"network": {"destination_ip": "198.51.100.20"}}}
    ok = verify_ioc({"type": "ipv4", "value": "198.51.100.20"}, payload)
    bad = verify_ioc({"type": "ipv4", "value": "203.0.113.99"}, payload)
    assert ok["status"] == "supported"
    assert bad["status"] == "unsupported"
