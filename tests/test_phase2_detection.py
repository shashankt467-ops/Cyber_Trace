"""Phase 2 detection tests: runtime GAP_EVENT detection & Sigma v2 DuckDB correlation."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from backend.app import correlate, gaps
from backend.app.custody import Case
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


def _assert_valid_refs(refs):
    assert len(refs) >= 1
    for ref in refs:
        assert ref["event_id"]
        assert SHA256_RE.match(ref["sha256"])


def test_synthetic_case_gaps_and_correlations(tmp_path):
    paths = generate(tmp_path / "inputs")
    root = tmp_path / "case"
    api = _client(root)
    _, receipt = _ingest_and_seal(api, [(p.name, p.read_bytes()) for p in paths])
    bundle_id = receipt["bundle_id"]

    # --- GAP_EVENT endpoint ---
    gaps_resp = api.get(f"/cases/{bundle_id}/gaps")
    assert gaps_resp.status_code == 200, gaps_resp.text
    gap_data = gaps_resp.json()
    assert gap_data["case_id"] == bundle_id
    kinds = {g["kind"] for g in gap_data["gaps"]}

    # Expected gaps on the 5,015 synthetic events:
    # - CLEAR_OBSERVED (Security 1102)
    # - SEQUENCE_HOLE (EventRecordID 102 -> 119, 16 missing IDs)
    # - CLOCK_JUMP (Security 4616, -47,000 ms)
    # Benign 1100 -> 4608 (60s later) MUST be suppressed, NOT emitted as SERVICE_STOP_NO_START.
    assert "CLEAR_OBSERVED" in kinds
    assert "SEQUENCE_HOLE" in kinds
    assert "CLOCK_JUMP" in kinds
    assert "SERVICE_STOP_NO_START" not in kinds
    assert len(gap_data["diagnostics"]["benign_restarts"]) == 1
    assert gap_data["diagnostics"]["benign_restarts"][0]["restart_delta_ms"] == 60_000

    for g in gap_data["gaps"]:
        _assert_valid_refs(g["evidence_refs"])

    clock_gap = next(g for g in gap_data["gaps"] if g["kind"] == "CLOCK_JUMP")
    assert clock_gap["host"] == "ws1"
    assert clock_gap["details"]["clock_jump_ms"] == -47_000
    assert clock_gap["details"]["uncertainty_window_ms"] == 47_000
    assert clock_gap["details"]["direction"] == "backward"

    seq_gap = next(g for g in gap_data["gaps"] if g["kind"] == "SEQUENCE_HOLE")
    assert seq_gap["details"]["prev_record_id"] == 102
    assert seq_gap["details"]["next_record_id"] == 119
    assert seq_gap["details"]["missing_count"] == 16
    assert len(seq_gap["evidence_refs"]) == 2

    clear_gap = next(g for g in gap_data["gaps"] if g["kind"] == "CLEAR_OBSERVED")
    assert clear_gap["details"]["event_code"] == 1102
    assert clear_gap["channel"] == "Security"

    # Deterministic re-run produces identical gap_ids.
    gaps_resp_2 = api.get(f"/cases/{bundle_id}/gaps")
    assert gaps_resp_2.json()["gaps"] == gap_data["gaps"]

    # --- Correlations endpoint ---
    corr_resp = api.get(f"/cases/{bundle_id}/correlations?include_suppressed=false")
    assert corr_resp.status_code == 200, corr_resp.text
    corr_data = corr_resp.json()
    active_findings = corr_data["findings"]
    assert all(f["disposition"] == "ACTIVE" for f in active_findings)

    active_rules = {f["rule_id"] for f in active_findings}
    assert "brute_force_then_success" in active_rules
    assert "suspicious_powershell_chain" in active_rules
    assert "process_file_modification" in active_rules
    assert "process_outbound_network" in active_rules
    assert "benign_service_restart" not in active_rules

    for f in active_findings:
        _assert_valid_refs(f["evidence_refs"])

    # Brute force -> success cites 5 failures + 1 success (6 refs).
    bf = next(f for f in active_findings if f["rule_id"] == "brute_force_then_success")
    assert bf["claim_key"] == "BRUTE_FORCE_THEN_SUCCESS"
    assert bf["parameters"]["fail_count"] == 5
    assert bf["parameters"]["followed_by_success"] is True
    assert bf["parameters"]["host"] == "ws1"
    assert len(bf["evidence_refs"]) == 6

    # Suspicious PowerShell launch chain (T1059.001).
    ps = next(f for f in active_findings if f["rule_id"] == "suspicious_powershell_chain")
    assert "T1059.001" in ps["mitre"]
    assert ps["parameters"]["process_basename"] == "powershell.exe"
    assert ps["parameters"]["host"] == "ws1"
    assert len(ps["evidence_refs"]) == 2

    # Staged file write -> execution chain (P -> stage.exe -> Q).
    staged = [
        f for f in active_findings
        if f["rule_id"] == "process_file_modification"
        and f["claim_key"] == "PROCESS_FILE_STAGED_EXECUTION"
    ]
    assert len(staged) == 1
    assert staged[0]["parameters"]["path"] == "stage.exe"
    assert staged[0]["parameters"]["executed_process_entity_id"] == "Q"
    assert len(staged[0]["evidence_refs"]) == 3

    # Outbound network from Q -> 203.0.113.8:443.
    net = next(f for f in active_findings if f["rule_id"] == "process_outbound_network")
    assert net["parameters"]["dst_ip"] == "203.0.113.8"
    assert net["parameters"]["process_entity_id"] == "Q"

    # Routine noise (1,250 file writes + 1,250 internal network flows + 1 benign restart) suppressed!
    assert corr_data["summary"]["suppressed_count"] == 2501
    assert corr_data["summary"]["by_rule_suppressed"]["benign_service_restart"] == 1
    assert corr_data["summary"]["by_rule_suppressed"]["process_file_modification"] == 1250
    assert corr_data["summary"]["by_rule_suppressed"]["process_outbound_network"] == 1250

    # Raw Parquet/SQLite event count untouched at exactly 5,015.
    case = Case(root)
    with case.transaction() as db, case.analytics(db) as analytics:
        total = analytics.execute("SELECT count(*) FROM normalized_events").fetchone()[0]
        assert total == 5015


def test_additional_gap_indicators(tmp_path):
    """Verify System 104 clear, 4612 drop, Kernel-General 1 jump, and unstarted 1100."""
    lines = [
        {"timestamp": "2026-01-15T01:00:00Z", "host": "srv1", "EventID": 104,
         "EventRecordID": 1, "channel": "System", "provider": "Microsoft-Windows-Eventlog"},
        {"timestamp": "2026-01-15T01:01:00Z", "host": "srv1", "EventID": 4612,
         "EventRecordID": 2, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing"},
        {"timestamp": "2026-01-15T01:02:00Z", "host": "srv1", "EventID": 1,
         "provider": "Microsoft-Windows-Kernel-General",
         "OldTime": "2026-01-15T01:02:00Z", "NewTime": "2026-01-15T01:02:15Z"},
        {"timestamp": "2026-01-15T01:03:00Z", "host": "srv1", "EventID": 1100,
         "EventRecordID": 3, "channel": "Security", "provider": "Microsoft-Windows-Eventlog"},
    ]
    payload = "\n".join(json.dumps(x) for x in lines).encode("utf-8")
    api = _client(tmp_path / "case")
    _ingest_and_seal(api, [("win.jsonl", payload)])

    res = api.get("/cases/default/gaps")
    assert res.status_code == 200
    kinds = {g["kind"] for g in res.json()["gaps"]}
    assert {"CLEAR_OBSERVED", "AUDIT_QUEUE_EXHAUSTED", "CLOCK_JUMP", "SERVICE_STOP_NO_START"} <= kinds

    # Unknown case returns 404.
    assert api.get("/cases/does-not-exist/gaps").status_code == 404
    assert api.get("/cases/does-not-exist/correlations").status_code == 404


def test_direct_engine_filters_and_auth(tmp_path):
    paths = generate(tmp_path / "inputs")
    root = tmp_path / "case"
    api = _client(root)
    _ingest_and_seal(api, [(p.name, p.read_bytes()) for p in paths])

    # Bearer token required.
    assert api.get("/cases/default/gaps", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert api.get("/cases/default/correlations", headers={"Authorization": "Bearer wrong"}).status_code == 401

    case = Case(root)
    with case.transaction() as db, case.analytics(db, materialize=True) as analytics:
        clock_only = gaps.detect_gaps(analytics, kind="CLOCK_JUMP", host="ws1")
        assert clock_only["summary"]["total"] == 1
        assert clock_only["gaps"][0]["kind"] == "CLOCK_JUMP"

        ps_only = correlate.run_correlations(analytics, rule_id="suspicious_powershell_chain",
                                             include_suppressed=False)
        assert ps_only["summary"]["returned"] == 1
        assert ps_only["findings"][0]["rule_id"] == "suspicious_powershell_chain"
