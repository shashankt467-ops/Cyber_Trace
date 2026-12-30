"""Round 3 regression cases. No live evidence, accounts, listeners or network required."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend.app.profile import RULE_FILE, load_profile

BASE = 1700000000000
ROUTE = "/cases/default/"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "isolated"))
    monkeypatch.delenv("CYBERTRACE_ADMIN_APPROVALS", raising=False)
    from backend.app.main import create_app
    with TestClient(create_app(tmp_path / "case", "test"), base_url="http://localhost",
                    headers={"Authorization": "Bearer test"}) as client:
        yield client


def upload(api, *files):
    return api.post("/ingest", data={"origin": "lab", "transfer_method": "local"},
                    files=[("files[]", item) for item in files])


def ingest(api, rows):
    r = upload(api, ("data.json", json.dumps(rows).encode()))
    assert r.status_code == 201, r.text
    return r.json()["files"][0]


def login(ms, target="u", code=4625, host="pc", **extra):
    return dict(EventID=code, timestamp=BASE+ms, host=host, target_user=target,
                src_ip="192.0.2.9", **extra)


def matches(api, **params):
    r = api.get(ROUTE+"correlations", params=params)
    assert r.status_code == 200, r.text
    return r.json()["findings"]


def test_distinct_targets_expiry_and_scoping(api):
    events = [login(0, "a"), login(1, "a"), login(2, "b"), login(3, "c"), login(4, "d"),
              login(5, "e", host="unrelated"), login(600001, "e"),
              login(1300000, "x"), login(1300001, "y"), login(1300002, "z"),
              login(1300003, "t"), login(1900001, "w")]
    ingest(api, events[::-1])
    spray, = matches(api, attack_type="password_spray")
    assert spray["parameters"]["distinct_accounts"] == len(spray["evidence_refs"]) == 5
    assert matches(api, account="e", attack_type="password_spray") == [spray]
    assert not matches(api, account="absent", attack_type="password_spray")
    report = api.get(ROUTE+"report").json()
    assert report["findings"] == [spray]
    assert {e["event_id"] for e in report["attack_graph"]["edges"]} == {
        r["event_id"] for r in spray["evidence_refs"]}


def test_burst_boundaries_ties_and_rearm(api):
    rows = []
    for i, (span, follow) in enumerate(((300000, 600000), (300001, 1), (300000, 600001), (300000, 0))):
        rows += [login(t, str(i)) for t in [0, 1, 2, 3, span]]
        rows.append(login(span+follow, str(i), 4624))
    rows += [login(t, "repeat") for t in (0,1,2,3,4,350000,350001,350002,350003,350004)]
    ingest(api, rows[::-1])
    findings = matches(api, attack_type="credential_access")
    params = [f["parameters"] for f in findings]
    assert sorted(p["target_user"] for p in params) == ["0", "2", "3", "repeat", "repeat"]
    assert [p["target_user"] for p in params if p["followed_by_success"]] == ["0"]


def test_duplicate_imports_preserve_custody_without_double_counting(api):
    rows = [login(i) for i in range(3)] + [dict(host="pc", EventID=1102)]
    first, second = ingest(api, rows), ingest(api, rows)
    assert first["source_file_id"] != second["source_file_id"]
    assert api.post(ROUTE+"explore", json={}).json()["total"] == 8
    assert not matches(api)
    assert api.get(ROUTE+"gaps").json()["summary"]["total"] == 1


def test_realistic_linux_authentication(api):
    lines = [f"2026-01-01T10:00:0{i}Z srv sshd[7]: {status} password for lin from 192.0.2.7 port 22 ssh2"
             for i, status in enumerate(["Failed"]*5+["Accepted"])]
    assert upload(api, ("auth.log", "\n".join(lines).encode())).status_code == 201
    result, = matches(api)
    assert result["parameters"]["target_user"] == "lin" and len(result["evidence_refs"]) == 6


def test_scoped_admin_context_and_reused_identity(api, monkeypatch):
    policy = dict(ticket="CHG-18", host="desk-1", account="alice", tool_sha256="a"*64,
                  dst_ip="192.0.2.20", dst_port=443, start_ms=BASE, expires_ms=BASE+100)
    monkeypatch.setenv("CYBERTRACE_ADMIN_APPROVALS", json.dumps([policy]))
    def rec(t, domain, actor="alice", boot="A", **extra):
        return dict(domain=domain, timestamp=BASE+t, host="desk-1", actor_user=actor, boot_id=boot,
                    process_entity_id="routine-1", **extra)

    def flow(t, port=443, **extra):
        return rec(t, "network", dst_ip="192.0.2.20", dst_port=port, direction="outbound", **extra)

    ingest(api, [rec(0, "process", Image="editor.exe", Hashes="SHA256="+"a"*64),
                 flow(1), flow(2, 8443), flow(3, actor="bob"), flow(4, boot="B"), flow(100),
                 rec(200, "process", actor="bob", Image="other.exe"), flow(201, actor="bob")])
    findings = matches(api)
    assert len(findings) == 5
    suppressed, = [f for f in findings if f["disposition"] == "SUPPRESSED"]
    assert suppressed["suppression"]["policy_id"] == "CHG-18"
    assert suppressed["last_seen_ms"] == BASE+1
    assert [f["parameters"]["actor_user"] for f in findings if f["last_seen_ms"] == BASE+201] == ["bob"]
    assert len(matches(api, account="alice", include_suppressed=False)) == 3
    assert api.get(ROUTE+"graph").json()["summary"]["nodes_by_type"]["Process"] == 2
    monkeypatch.setenv("CYBERTRACE_ADMIN_APPROVALS", "invalid")
    assert all(f["disposition"] == "ACTIVE" for f in matches(api))


def test_clock_witnesses_and_unprovable_order(api):
    jump = dict(host="pc", PreviousTime=BASE+47000, NewTime=BASE, timestamp=BASE)
    ingest(api, [dict(**jump, EventID=4616), dict(**jump, EventID=1, provider="Kernel-General"),
                 dict(**jump, EventID=4616, channel="Application"),
                 *[login(i) for i in range(5)], login(60, code=4624)])
    gap, = api.get(ROUTE+"gaps").json()["gaps"]
    assert gap["kind"] == "CLOCK_JUMP" and len(gap["evidence_refs"]) == 2
    assert gap["details"]["clock_jump_ms"] == -47000
    burst, = matches(api)
    assert not burst["parameters"]["followed_by_success"]


def test_unambiguous_restarts_only(api):
    def marker(host, ms, code):
        return dict(host=host, timestamp=BASE+ms, EventID=code)

    ingest(api, [marker("two", 0, 1100), marker("two", 100, 1100), marker("two", 200, 4608),
                 marker("jump", 0, 1100), marker("jump", 100, 4616), marker("jump", 200, 4608),
                 marker("tie", 0, 1100), marker("tie", 0, 4608)])
    gaps = api.get(ROUTE+"gaps").json()["gaps"]
    stops = sorted(g["host"] for g in gaps if g["kind"] == "SERVICE_STOP_NO_START")
    assert stops == ["jump", "tie", "two"]
    restart, = matches(api, include_suppressed=True, attack_type="service_restart")
    assert restart["parameters"]["host"] == "two"
    assert restart["parameters"]["restart_delta_ms"] == 100
    assert restart["disposition"] == "SUPPRESSED"


def test_time_conflicts_and_missing_dates(api):
    file = ingest(api, [dict(host="pc", source_tz="America/New_York", timestamp=t) for t in
                        ("2026-11-01T01:30:00", "2026-03-08T02:15:00", "2026-01-01T12:00:00Z")] +
                  [{"timestamp": "2026-01-01 12:00:00 UTC"}])
    fold, skip, conflict, explicit = [api.get("/events/"+eid).json() for eid in file["sample_event_ids"]]
    assert fold["time"] is None and len(fold["metadata"]["time_candidates_ms"]) == 2
    assert skip["time"] is None and skip["metadata"]["time_candidates_ms"] == []
    assert conflict["metadata"]["time_conflict"] and "ORDER_UNCERTAIN" in conflict["metadata"]["flags"]
    assert explicit["time"] == conflict["time"] and explicit["source_tz"] == "UTC"


def test_reused_session_after_reboot_is_unrelated(api):
    ingest(api, [login(0, code=4624, session="a", boot_id="first"),
                 dict(host="pc", timestamp=BASE+10, actor_user="u", domain="process",
                      session="a", boot_id="second", Image="pwsh.exe")])
    assert matches(api) == []


def test_alias_pairing_and_policy_direction(api):
    ingest(api, [login(0, code=4624, session="a"), login(10, code=4624, session="b"),
                 dict(host="pc", timestamp=BASE+20, actor_user="u", domain="process",
                      session="a", Image="pwsh.exe"),
                 dict(host="pc", EventID=4719, AuditPolicyChanges="Success added"),
                 dict(host="pc", EventID=1102, provider="OtherEventlog"),
                 dict(host="pc", EventID=4612, provider="Other")])
    f, = matches(api)
    assert f["parameters"]["delta_ms"] == 20
    change, = api.get(ROUTE+"gaps").json()["gaps"]
    assert change["details"]["coverage_change"] == "increased"


@pytest.mark.parametrize("bad", [b"\ntitle: Duplicate", b"\nname: duplicate", b"\nbad: &a [1, 2]",
                                 b"\nother: !!python/tuple [1]", b"\nunknown: true"])
def test_profile_rejects_unsupported_yaml(bad):
    with pytest.raises(ValueError):
        load_profile(RULE_FILE.read_bytes()+bad)


def test_alias_mismatch_and_threshold_validation():
    data = RULE_FILE.read_bytes()
    for old, new in [(b"interpreter_start: actor_user", b"interpreter_start: host"),
                     (b"gte: 5", b"gte: 0"), (b"timespan: 10m", b"timespan: 30d")]:
        with pytest.raises(ValueError):
            load_profile(data.replace(old, new))


def test_request_boundary(api):
    for malformed in (b'{"host":"a","host":"b"}', b'{"host":', b'{"extra":"private text"}'):
        r = api.post(ROUTE+"explore", content=malformed, headers={"Content-Type": "application/json"})
        assert r.status_code == 422 and malformed not in r.content and b"private text" not in r.content
    assert api.post("/verify", content=b" "*1048577).status_code == 413
    assert api.post("/seal", json={"source_file_ids": []}).status_code == 422
    assert upload(api, ("x.json", b'{"name":1,"name":2}')).status_code == 422
    assert upload(api, ("x.csv", b"name,name\n1,2\n")).status_code == 422
    assert api.get(ROUTE+"triage").json()["total"] == 0
    r = api.post("/ingest", content=b"invalid form", headers={
        "Authorization": "", "Content-Type": "multipart/form-data"})
    assert r.status_code == 401
    assert api.get("/manifest", headers=[("Authorization", "Bearer test")]*2).status_code == 401


def test_streamed_limits_and_batch_rollback(api):
    # Use a short declared size to exercise the byte counter without a huge upload.
    headers = {"Content-Type": "multipart/form-data; boundary=sizes", "Content-Length": "12"}
    assert api.post("/ingest", content=b"--sizes\r\nextra", headers=headers).status_code in (400, 413)
    assert api.post("/ingest", content=b"", headers={"Content-Length": "600000000"}).status_code == 413
    assert api.post("/verify", content=iter([b" " * 1048576, b" "])).status_code == 413
    good = ("first.json", json.dumps([login(0)]).encode())
    assert upload(api, good, ("invalid.json", b'{"a":1,"a":2}')).status_code == 422
    assert api.get(ROUTE+"triage").json()["total"] == 0
    assert upload(api, good).status_code == 201


def test_metadata_has_one_interpretation(api):
    file = ("files[]", ("event.json", b'{"host":"station"}'))
    props = [("origin", (None, "desk")), ("transfer_method", (None, "local"))]
    for extra in [("origin", (None, "second")), ("unexpected", (None, "extra")),
                  ("host_hint", (None, "invalid\nhost"))]:
        assert api.post("/ingest", files=[file, *props, extra]).status_code == 422
    assert api.get(ROUTE+"triage?host=first&host=second").status_code == 422
    assert api.get(ROUTE+"triage").json()["total"] == 0
    assert api.post("/verify", content=b"{}", headers={"Content-Length": "4"}).status_code == 400
    assert api.post("/ingest", files=[file, file, *props]).status_code == 201


def test_checkpoint_requires_one_bounded_object(api, tmp_path):
    from backend.app.main import create_app
    source = ingest(api, [login(0)])
    receipt = api.post("/seal", json={"source_file_ids": [source["source_file_id"]]}).json()
    checkpoint = tmp_path / "independent.json"
    good = json.dumps(receipt["checkpoint"])
    with TestClient(create_app(tmp_path / "case", "test", trusted_checkpoint=checkpoint),
                    base_url="http://localhost", headers={"Authorization": "Bearer test"}) as other:
        for invalid in ('{"seq":1,'+good[1:], '{"unknown":1,'+good[1:], ' '*4096+good):
            checkpoint.write_text(invalid)
            assert other.get("/manifest").status_code == 409
            assert other.post("/verify", json={}).json()["status"] == "FAIL"
        checkpoint.write_text(good)
        assert other.post("/verify", json={}).json()["status"] == "PASS"


def test_storage_guards(api, tmp_path):
    ingest(api, [login(0)])
    from backend.app.custody import case_part
    root = tmp_path / "case"
    for candidate in ("../../other", r"C:\other", r"\\server\share", "source:stream", "file://source"):
        with pytest.raises(ValueError):
            case_part(root, candidate, "evidence")
    with sqlite3.connect(root / "case.sqlite3") as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT OR REPLACE INTO audit_chain SELECT * FROM audit_chain")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO audit_chain SELECT seq+2,utc_ms,actor,action,details,entry_hash,entry_hash FROM audit_chain")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO audit_chain SELECT seq+1,utc_ms,actor,action,details,prev_hash,entry_hash FROM audit_chain")


def test_paired_alignment_review_only_and_pagination(api):
    rows = [dict(host=h, timestamp=BASE+10000*i+delay, request_id=str(i))
            for i, skew in enumerate([995, 1000, 1010])
            for h, delay in [("client", 0), ("reference", skew)]]
    ingest(api, rows)
    url = ROUTE+"alignment"
    query = dict(host="client", reference_host="reference", from_ms=BASE, to_ms=BASE+25000, uncertainty_ms=5)
    result = api.post(url, json=query).json()
    assert result["review_only"] and len(result["anchors"]) == 3
    assert result["offset_ms"] == 1000 and result["max_residual_ms"] == 10
    assert result["records"][1]["flags"] == ["ORDER_UNCERTAIN"]
    second = api.post(url, json=dict(query, offset=1, limit=1)).json()
    assert second["records"] == result["records"][1:2]
    assert api.post(url, json=dict(query, tolerance_ms=9)).status_code == 422
    assert api.post(url, json=dict(query, to_ms=BASE+12000)).status_code == 422
    manual = api.post(url, json=dict(query, offset_ms=-500)).json()
    assert manual["records"][0]["effective_ms"] == BASE-500
    assert api.get("/events/"+manual["records"][0]["event_id"]).json()["time"] == BASE
    ingest(api, [rows[0]])
    assert api.post(url, json=query).status_code == 422
    ingest(api, [dict(host="client", EventID=4616, timestamp=BASE+1)])
    assert api.post(url, json=dict(query, offset_ms=1)).status_code == 422


def test_unrelated_report_claim_blocked(api, monkeypatch):
    from backend.app import report
    ingest(api, [dict(host="pc", EventID=1102)])
    original = report.build_report_payload

    def substitute(**kwargs):
        result = original(**kwargs)
        result["gaps"][0]["explanation"] = "Unsupported claim with genuine citations"
        return result

    monkeypatch.setattr(report, "build_report_payload", substitute)
    assert api.get(ROUTE+"report").status_code == 409
