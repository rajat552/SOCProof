from __future__ import annotations
import json
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.core.db import Base, get_db
from backend.app.services.seed import seed_demo_data


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    seed_demo_data(db)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()


def test_health_models_and_references(client: TestClient):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert "X-Request-ID" in r.headers
    assert r.json()["data"]["status"] == "ok"

    m = client.get("/api/v1/models")
    assert m.status_code == 200
    assert len(m.json()["data"]["models"]) >= 1

    refs = client.get("/api/v1/references/attack")
    assert refs.status_code == 200
    assert len(refs.json()["data"]) >= 1


def test_full_analysis_run_reverify_review_and_export(client: TestClient):
    # Redaction preview
    rp = client.post("/api/v1/analyses/redaction-preview", json={"raw_input": "user=alice@corp.local"})
    assert rp.status_code == 200
    assert rp.json()["data"]["redaction_count"] == 1

    # Invalid JSON rejected with standardized error envelope
    bad = client.post("/api/v1/analyses", json={"title": "Bad", "source_type": "json", "raw_input": "{bad"})
    assert bad.status_code == 400
    assert "error" in bad.json()
    assert "request_id" in bad.json()["error"]

    # Create valid analysis
    ev = {
        "event_id": "evt-e2e-1",
        "host": "FIN-01",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
        "destination_ip": "198.51.100.20",
    }
    created = client.post("/api/v1/analyses", json={
        "title": "E2E PowerShell Test",
        "source_type": "json",
        "raw_input": json.dumps(ev),
        "language": "en",
    })
    assert created.status_code == 200
    aid = created.json()["data"]["id"]

    # Run model & verify
    run_res = client.post(f"/api/v1/analyses/{aid}/runs", json={"prompt_profile": "default"})
    assert run_res.status_code == 200
    run_data = run_res.json()["data"]
    assert run_data["schema_valid"] is True
    assert run_data["is_simulated"] is True
    assert len(run_data["findings"]) > 0
    rid = run_data["id"]
    fid = run_data["findings"][0]["id"]

    # Re-verify stored run
    reverify = client.post(f"/api/v1/runs/{rid}/verify")
    assert reverify.status_code == 200
    assert reverify.json()["data"]["id"] == rid
    fid = reverify.json()["data"]["findings"][0]["id"]

    # Dispute without rationale fails, with rationale succeeds
    fail_rev = client.post(f"/api/v1/findings/{fid}/review", json={"review_status": "disputed", "reviewer_note": ""})
    assert fail_rev.status_code == 400
    ok_rev = client.post(f"/api/v1/findings/{fid}/review", json={"review_status": "disputed", "reviewer_note": "Confirmed benign in context"})
    assert ok_rev.status_code == 200

    # Export JSON, CSV, Markdown
    for fmt in ("json", "csv", "markdown"):
        exp = client.get(f"/api/v1/runs/{rid}/export?format={fmt}")
        assert exp.status_code == 200
        assert len(exp.text) > 20


def test_benchmark_controlled_challenge_and_suite_freeze(client: TestClient):
    suites = client.get("/api/v1/benchmarks/suites").json()["data"]
    challenge = next(s for s in suites if s["name"] == "SOCProof Controlled Verifier Challenge")
    assert challenge["frozen"] is True

    run_res = client.post("/api/v1/benchmarks/runs", json={"suite_id": challenge["id"], "prompt_profile": "default"})
    assert run_res.status_code == 200
    brun = run_res.json()["data"]
    assert brun["status"] == "completed"
    overall = brun["metrics"]["overall"]
    assert overall["tp"] == 5
    assert overall["tn"] == 1
    assert overall["fp"] == 0
    assert overall["fn"] == 0
    assert overall["recall"] == 1.0
    assert overall["precision"] == 1.0

    # Create draft suite -> import -> freeze -> reject further import
    draft = client.post("/api/v1/benchmarks/suites", json={"name": "Draft Test Suite", "version": "1.0"}).json()["data"]
    imp = client.post(f"/api/v1/benchmarks/suites/{draft['id']}/cases/import", json={
        "cases": [{
            "case_key": "D-1",
            "title": "Draft Case",
            "category": "clean_control",
            "input_event": {"host": "H1", "process_name": "whoami.exe"},
            "expected": {"should_flag": False},
        }]
    })
    assert imp.status_code == 200
    frz = client.post(f"/api/v1/benchmarks/suites/{draft['id']}/freeze")
    assert frz.status_code == 200
    assert frz.json()["data"]["frozen"] is True

    imp_after = client.post(f"/api/v1/benchmarks/suites/{draft['id']}/cases/import", json={
        "cases": [{
            "case_key": "D-2",
            "title": "Blocked Case",
            "category": "clean_control",
            "input_event": {"host": "H2"},
            "expected": {"should_flag": False},
        }]
    })
    assert imp_after.status_code == 409
