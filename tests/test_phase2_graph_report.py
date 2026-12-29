"""Phase 2 Step 2 tests: NetworkX Attack Graph & deterministic evidence-locked reports."""
import csv
import hashlib
import io
import json
import re

import pytest
from fastapi.testclient import TestClient

from backend.app.custody import Case
from backend.app.report import sanitize_csv_cell
from sample_data.synthetic.generate_case import generate

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@pytest.fixture(autouse=True)
def isolate_module_app(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "default"))


def _client(root):
    from backend.app.main import create_app
    return TestClient(
        create_app(root, "test-token"),
        base_url="http://localhost",
        headers={"Authorization": "Bearer test-token"},
    )


def _ingest_and_seal(api, files):
    batch = api.post(
        "/ingest",
        data={"origin": "test", "transfer_method": "copy"},
        files=[("files[]", item) for item in files],
    )
    assert batch.status_code == 201, batch.text
    ids = [f["source_file_id"] for f in batch.json()["files"]]
    receipt = api.post("/seal", json={"source_file_ids": ids})
    assert receipt.status_code == 201, receipt.text
    return batch.json(), receipt.json()


def test_attack_graph_and_reports_on_synthetic_case(tmp_path):
    paths = generate(tmp_path / "inputs")
    root = tmp_path / "case"
    api = _client(root)
    _, receipt = _ingest_and_seal(api, [(p.name, p.read_bytes()) for p in paths])
    bundle_id = receipt["bundle_id"]

    # --- Attack Graph ---
    resp = api.get(f"/cases/{bundle_id}/graph")
    assert resp.status_code == 200, resp.text
    graph = resp.json()
    assert graph["case_id"] == bundle_id
    assert graph["summary"]["is_weakly_connected"] is True
    assert graph["summary"]["connected_components"] == 1
    assert graph["summary"]["node_count"] >= 9
    assert graph["summary"]["edge_count"] >= 15

    node_types = {n["type"] for n in graph["nodes"]}
    assert {"Host", "User", "Process", "File", "Network", "GAP_EVENT"} <= node_types

    relations = {e["relation"] for e in graph["edges"]}
    assert {
        "AUTHENTICATED_AS",
        "FAILED_LOGIN",
        "SPAWNED",
        "WROTE_FILE",
        "EXECUTED_ARTIFACT",
        "CONNECTED_OUTBOUND",
        "LOG_GAP_AT",
    } <= relations

    # Every edge carries valid event_id and SHA-256 citation.
    for edge in graph["edges"]:
        assert edge["event_id"]
        assert SHA256_RE.match(edge["sha256"])
        assert edge["source"] and edge["target"]
        assert edge["timestamp_utc"] is not None

    # Determinism check.
    resp2 = api.get(f"/cases/{bundle_id}/graph")
    assert resp2.json() == graph

    # --- JSON Report ---
    r_json = api.get(f"/cases/{bundle_id}/report?format=json")
    assert r_json.status_code == 200
    assert r_json.headers["X-Content-SHA256"] == hashlib.sha256(r_json.content).hexdigest()
    assert r_json.headers["X-Content-Type-Options"] == "nosniff"
    assert r_json.headers["Cache-Control"] == "no-store"
    report_obj = json.loads(r_json.content)
    assert report_obj["custody"]["total_raw_events"] == 5015
    assert report_obj["custody"]["sealed"] is True
    assert report_obj["custody"]["bundle_sha256"] == receipt["bundle_sha256"]
    assert report_obj["custody"]["verification_status"] == "UNANCHORED"
    assert len(report_obj["findings"]) >= 4
    assert len(report_obj["gaps"]) == 3
    for f in report_obj["findings"]:
        assert len(f["evidence_refs"]) >= 1
        assert all(SHA256_RE.match(r["sha256"]) for r in f["evidence_refs"])
    for g in report_obj["gaps"]:
        assert len(g["evidence_refs"]) >= 1
        assert all(SHA256_RE.match(r["sha256"]) for r in g["evidence_refs"])

    # Deterministic digest on re-export.
    r_json_2 = api.get(f"/cases/{bundle_id}/report?format=json")
    assert r_json_2.headers["X-Content-SHA256"] == r_json.headers["X-Content-SHA256"]

    # --- Markdown Report ---
    r_md = api.get(f"/cases/{bundle_id}/report?format=md")
    assert r_md.status_code == 200
    assert r_md.headers["X-Content-SHA256"] == hashlib.sha256(r_md.content).hexdigest()
    md_text = r_md.content.decode("utf-8")
    assert "## Custody & Integrity Summary" in md_text
    assert "`5015`" in md_text
    assert "brute_force_then_success" in md_text
    assert "suspicious_powershell_chain" in md_text
    assert "CLOCK_JUMP" in md_text
    assert "CLEAR_OBSERVED" in md_text
    assert "SEQUENCE_HOLE" in md_text
    assert len(re.findall(r"sha256=`[0-9a-f]{64}`", md_text)) >= 10

    # --- CSV Report ---
    r_csv = api.get(f"/cases/{bundle_id}/report?format=csv")
    assert r_csv.status_code == 200
    assert r_csv.headers["X-Content-SHA256"] == hashlib.sha256(r_csv.content).hexdigest()
    csv_text = r_csv.content.decode("utf-8")
    reader = list(csv.reader(io.StringIO(csv_text)))
    assert reader[0][0] == "record_type"
    assert reader[1][0] == "CUSTODY"
    assert reader[1][11] == "5015"
    data_rows = reader[2:]
    assert len(data_rows) >= 10
    assert all(SHA256_RE.match(row[9]) for row in data_rows)
    # Verify NO cell begins with an unescaped dangerous formula character.
    for row in reader:
        for cell in row:
            assert not cell.startswith(("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20"))

    # Raw Parquet/SQLite event count untouched.
    case = Case(root)
    with case.transaction() as db, case.analytics(db) as analytics:
        assert analytics.execute("SELECT count(*) FROM normalized_events").fetchone()[0] == 5015
        assert analytics.execute(
            "SELECT count(*) FROM normalized_events WHERE json_extract_string(metadata, '$.path') = '=1+1'"
        ).fetchone()[0] == 1


def test_csv_injection_neutralization():
    assert sanitize_csv_cell("=1+1") == "'=1+1"
    assert sanitize_csv_cell("+cmd|' /C calc'!A0") == "'+cmd|' /C calc'!A0"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(1+1)") == "'@SUM(1+1)"
    assert sanitize_csv_cell("\uff1d1+1") == "'\uff1d1+1"
    assert sanitize_csv_cell("  \ufeff=1+1") == "'  \ufeff=1+1"
    assert sanitize_csv_cell("\t=1+1") == "'\\t=1+1"
    assert sanitize_csv_cell("normal text") == "normal text"
    assert sanitize_csv_cell(None) == ""


def test_graph_report_errors_and_tamper(tmp_path):
    api = _client(tmp_path / "case")
    batch, receipt = _ingest_and_seal(api, [("a.log", b"hello world")])
    sid = batch["files"][0]["source_file_id"]

    assert api.get("/cases/default/report?format=xml").status_code == 422
    assert api.get("/cases/missing/graph").status_code == 404
    assert api.get("/cases/missing/report?format=json").status_code == 404
    assert api.get("/cases/default/graph", headers={"Authorization": "Bearer bad"}).status_code == 401
    assert api.get("/cases/default/report", headers={"Authorization": "Bearer bad"}).status_code == 401

    # Tamper with evidence file -> fail closed with 409 INTEGRITY_FAILURE.
    (tmp_path / "case" / "evidence" / sid).write_bytes(b"tampered")
    # Also tamper Parquet to ensure analytics() catches it immediately.
    pq_path = tmp_path / "case" / "events" / (sid + ".parquet")
    pq_path.write_bytes(b"corrupt")
    assert api.get("/cases/default/graph").status_code == 409
    assert api.get("/cases/default/report?format=json").status_code == 409
