"""Regression checks at the same HTTP boundary used by the offline dashboard."""
import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "isolated"))
    from backend.app.main import create_app
    with TestClient(create_app(tmp_path / "case", "case-test"), base_url="http://localhost",
                    headers={"Authorization": "Bearer case-test"}) as client:
        yield client


def ingest(api, rows, *extra):
    files = [("files[]", item) for item in [("events.json", json.dumps(rows).encode()), *extra]]
    result = api.post("/ingest", data={"origin": "test", "transfer_method": "copy"}, files=files)
    assert result.status_code == 201, result.text
    return [item["source_file_id"] for item in result.json()["files"]]


def test_original_alone_must_match(api, tmp_path):
    ids = ingest(api, [{"EventID": 1102}], ("second.log", b"history"))
    assert api.post("/seal", json={"source_file_ids": ids}).status_code == 201
    path = tmp_path / "case" / "evidence" / ids[1]
    path.write_bytes(b"History")
    for route in ("/manifest", "/cases/default/dashboard", "/cases/default/gaps", "/cases/default/graph",
                  "/cases/default/triage", "/cases/default/correlations?attack_type=file_activity",
                  "/cases/default/correlations", "/cases/default/report?format=md"):
        result = api.get(route)
        assert result.status_code == 409, route
        assert result.json()["error"]["code"] == "INTEGRITY_FAILURE"
    assert api.post("/verify", json={}).json()["status"] == "FAIL"


def test_dashboard_snapshot(api, monkeypatch):
    from backend.app import correlate, report

    ids = ingest(api, [dict(host="lab", EventID=event, timestamp=1700000000+i)
                       for i, event in enumerate([1100, 4608, 1102])])
    path = "/cases/default/dashboard"
    assert api.get(path, headers={"Authorization": ""}).status_code == 401
    assert api.get("/cases/unknown/dashboard").status_code == 404
    assert api.get(path+"?include_suppressed=true").json()["correlations"]["summary"]["returned"] == 1
    expected = {k: api.get("/cases/default/"+k, params={"include_suppressed": False}).json()
                for k in ("graph", "gaps", "correlations")}
    runs = []
    original = correlate.run_correlations

    def record_run(*args, **kwargs):
        runs.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(correlate, "run_correlations", record_run)
    monkeypatch.setattr(report, "export_report", lambda *a: pytest.fail("unrequested export"))
    data = api.get(path).json()
    assert len(runs) == 1
    assert data["manifest"] is None and data["open_custody"]["total_raw_events"] == 3
    assert all(data[k] == value for k, value in expected.items())
    assert api.post("/seal", json={"source_file_ids": ids}).status_code == 201
    sealed = api.get(path).json()
    assert sealed["manifest"] == api.get("/manifest").json()
    assert sealed["open_custody"] is None


def test_classify_then_correlate(api, tmp_path, monkeypatch):
    from backend.app import correlate
    from sample_data.synthetic.generate_case import generate

    base = "/cases/default/"
    files = [("files[]", (p.name, p.read_bytes())) for p in generate(tmp_path / "data")]
    assert api.post("/ingest", data={"origin": "test", "transfer_method": "copy"},
                    files=files).status_code == 201
    full = api.get(base + "correlations", params={"include_suppressed": False}).json()
    assert full["summary"]["active_count"] == 5
    assert full["summary"]["suppressed_count"] == 2501
    assert "scope" not in full
    executed = []
    for name, runner in correlate.RULE_RUNNERS.items():
        def track(db, rule, run=runner):
            executed.append(rule["id"])
            return run(db, rule)
        monkeypatch.setitem(correlate.RULE_RUNNERS, name, track)

    summary = api.get(base + "triage?limit=1").json()
    assert summary["total"] == sum(summary["by_behavior"].values()) == 5015
    assert summary["by_domain"] == dict(login=1256, process=1252, file=1252,
                                        network=1251, system_or_other=4)
    assert summary["account_count"] == 51 and len(summary["accounts"]) == 1
    assert api.get(base+"triage?limit=1&offset=1").json()["accounts"] != summary["accounts"]
    filters = dict(account=r"LAB\alex", host="ws1")
    profile = api.get(base+"triage", params=filters).json()
    assert profile["total"] == 15 and profile["by_behavior"]["clock_change"] == 1
    activities = {(x["role"], x["behavior"]): x["records"] for x in profile["accounts"][0]["activity"]}
    assert activities["target", "failed_login"] == 5
    assert activities["actor", "interpreter_start"] == 1
    logs = api.post(base+"explore", json=dict(**filters, behavior="failed_login")).json()
    assert logs["total"] == len(logs["rows"]) == 5
    assert not executed
    for kind, rule in summary["attack_types"].items():
        executed.clear()
        params = {} if kind == "service_restart" else filters
        result = api.get(base+"correlations", params=dict(**params, attack_type=kind)).json()
        assert executed == result["rules_evaluated"] == [rule]
        if kind == "service_restart":
            assert result["summary"]["suppressed_count"] == 1
        else:
            assert result["findings"] == [f for f in full["findings"] if f["rule_id"] == rule]
        if kind == "credential_access":
            assert result["scope"]["candidate_events"] == 6
            refs = result["findings"][0]["evidence_refs"]
            assert {r["sha256"] for r in logs["rows"]} <= {r["sha256"] for r in refs}


def test_scoped_process_keeps_related_evidence(api):
    def record(domain, t, pid, **extra):
        return dict(host="ws", timestamp=1700000000+t, domain=domain, process_entity_id=pid, **extra)

    ingest(api, [
        record("process", 0, "P", actor_user="alice", process_basename="tool.exe"),
        record("network", 1, "P", dst_ip="192.0.2.1", direction="outbound"),
        record("file", 2, "P", operation="create", file_hash_sha256="a"*64),
        record("process", 3, "Q", actor_user="bob", file_hash_sha256="a"*64),
        record("network", 4, "Q", dst_ip="192.0.2.2"),
    ])
    result = api.get("/cases/default/correlations?account=alice").json()
    assert result["scope"]["candidate_events"] == 4
    assert result["summary"]["total"] == 2
    assert sorted(len(f["evidence_refs"]) for f in result["findings"]) == [2, 3]
    assert all(f["parameters"]["actor_user"] == "alice" for f in result["findings"])
    assert api.get("/cases/default/triage").json()["unattributed"] == 3


def test_triage_validation_and_unknowns(api):
    url = "/cases/default/triage"
    ingest(api, [dict(EventID=4625, target_user="alice", actor_user="system"), {"message": "?"}])
    assert api.get(url, headers={"Authorization": ""}).status_code == 401
    assert api.get(url+"?limit=201").status_code == 422
    assert api.get(url+"?behavior=made_up").status_code == 422
    assert api.get("/cases/default/correlations?attack_type=made_up").status_code == 422
    assert api.get(url, params={"account": "' OR TRUE --"}).json()["total"] == 0
    result = api.get(url).json()
    assert result["undated"] == 2 and result["unattributed"] == 1
    assert result["by_behavior"] == {"other": 1, "failed_login": 1}
    assert result["accounts"][0]["account"] == "alice"
    assert api.get(url+"?account=system").json()["total"] == 0


def test_invalid_citations_never_export(api, monkeypatch):
    from backend.app import report
    ingest(api, [{"host": "pc", "EventID": 1102}])
    build = report.build_report_payload
    for field, value in [(None, None), ("sha256", "a"*64), ("byte_offset", -1), ("source_file_id", "other")]:
        def corrupt(**params):
            payload = build(**params)
            refs = payload["gaps"][0]["evidence_refs"]
            if field:
                refs[0][field] = value
            else:
                refs.clear()
            return payload
        monkeypatch.setattr(report, "build_report_payload", corrupt)
        assert api.get("/cases/default/report").status_code == 409


def test_first_party_windows_fields_and_report_boundaries(api):
    host = "desk\x60|<test>\nfile://local"
    events = [dict(host=host, timestamp=1700000000+i, EventID=4625, TargetUserName="user")
              for i in range(5)]
    events.append(dict(host=host, timestamp=1700000006, EventID=4624, TargetUserName="user",
                       IpAddress="192.0.2.1"))
    for event_id, fields in [(1, {"Image": "tool.exe"}), (11, {"TargetFilename": "test.log"}),
                             (3, {"DestinationIp": "192.0.2.5", "DestinationPort": "443"}),
                             (3, {"DestinationIp": "192.0.2.9", "Initiated": "false"})]:
        events.append(dict(host=host, timestamp=1700000100+len(events), EventID=event_id,
                           provider="Microsoft-Windows-Sysmon", ProcessGuid="P", **fields))
    events.append(dict(host=host, timestamp=1700000200, domain="file", operation="read",
                       path="read-only", process_entity_id="P"))
    ingest(api, events)
    payload = api.get("/cases/default/report").json()
    findings = {f["rule_id"]: f["parameters"] for f in payload["findings"]}
    assert len(payload["findings"]) == 3
    assert findings["brute_force_then_success"]["src_ip"] == "192.0.2.1"
    assert findings["process_outbound_network"]["dst_ip"] == "192.0.2.5"
    assert findings["process_file_modification"]["path"] == "test.log"
    edges = payload["attack_graph"]["edges"]
    assert not any(e["source"].startswith("network:") and e["relation"] == "FAILED_LOGIN" for e in edges)
    md = api.get("/cases/default/report?format=md")
    assert md.status_code == 200
    assert "file://" not in md.text and "<test>" not in md.text
    assert md.headers["cache-control"] == "no-store"
    assert md.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in md.headers["content-security-policy"]


def test_counter_order_and_audit_changes(api):
    logs = b'\n'.join([
        b'node=linux type=CONFIG_CHANGE msg=audit(1700000000.0:10): audit_enabled=0 res=1',
        b'node=linux type=SYSCALL msg=audit(1700000000.0:10): success=yes',
        b'node=linux type=CONFIG_CHANGE msg=audit(1700000001.0:13): op="remove_rule" res=0',
    ])
    events = [dict(host="ws", event_code=eid, Channel="Security", EventRecordID=i,
                   timestamp=1700000200-i) for i, eid in enumerate([4719, 4612, 1101], 1)]
    events += [dict(host="ws", EventID=4612, channel="Application"),
               dict(host="ws", EventID=4616, OldTime=1700000000, NewTime=1700000000)]
    ingest(api, events, ("audit.log", logs))
    result = api.get("/cases/default/gaps").json()
    assert result["summary"]["by_kind"] == {
        "POLICY_CHANGE": 1, "AUDIT_QUEUE_EXHAUSTED": 1, "DROPPED": 1,
        "SEQUENCE_HOLE": 1, "RULE_REMOVAL": 1, "AUDIT_DISABLED": 1,
    }
    by_kind = {g["kind"]: g for g in result["gaps"]}
    assert by_kind["SEQUENCE_HOLE"]["details"]["missing_count"] == 2
    assert by_kind["RULE_REMOVAL"]["confidence"] == "low"
    assert by_kind["AUDIT_DISABLED"]["details"]["success_confirmed"] is True


def test_absence_requires_declared_coverage(api):
    events = [dict(host="ws", domain="auth", timestamp=1700000040+minute*60+i, coverage_complete=True)
              for minute in [*range(10), 13] for i in range(10)]
    events += [dict(host="ws", domain="network", timestamp=1700000004, process_entity_id="missing",
                    process_coverage="complete"),
               dict(host="ws", domain="network", timestamp=1700000005, process_entity_id="unmonitored"),
               dict(host="ws", domain="process", timestamp=1700000000, process_entity_id="known"),
               dict(host="ws", domain="network", timestamp=1700000004, process_entity_id="known",
                    process_coverage="complete")]
    ingest(api, events)
    result = api.get("/cases/default/report").json()
    by_kind = {g["kind"]: g for g in result["gaps"]}
    assert len(result["gaps"]) == 2
    assert by_kind["VOLUME_DROP"]["details"]["first_three_counts"] == [0, 0, 0]
    assert by_kind["ORPHAN_FLOW"]["details"]["process_entity_id"] == "missing"


def test_checkpoint_mismatch_blocks_readers(api, tmp_path):
    from backend.app.main import create_app
    ids = ingest(api, [{"EventID": 1102}])
    seal = api.post("/seal", json={"source_file_ids": ids}).json()
    checkpoint = tmp_path / "trusted.json"
    checkpoint.write_text(json.dumps(seal["checkpoint"]))
    with TestClient(create_app(tmp_path / "case", "case-test", trusted_checkpoint=checkpoint),
                    base_url="http://localhost", headers={"Authorization": "Bearer case-test"}) as anchored:
        assert anchored.get("/cases/default/report").json()["custody"]["verification_status"] == "PASS"
        checkpoint.write_text(json.dumps({"seq": seal["checkpoint"]["seq"], "entry_hash": "0"*64}))
        assert anchored.get("/manifest").status_code == 409
        assert anchored.get("/cases/default/report").status_code == 409
        assert anchored.post("/cases/default/explore", json={}).status_code == 409
        assert anchored.post("/verify", json={}).json()["status"] == "FAIL"
