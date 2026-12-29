"""Phase 1 integration tests on disposable, persistent cases."""
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from statistics import median
from time import perf_counter_ns

import pyarrow as pa
import pyarrow.parquet as pq

import pytest
from fastapi.testclient import TestClient
from backend.app import events
from backend.app.custody import Case, SCHEMA
from sample_data.synthetic.generate_case import START, generate

EVTX = Path(os.getenv("EVTX_FIXTURE") or ".venv/test-security.evtx")


@pytest.fixture(autouse=True)
def isolate_module_app(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "default"))


def client(root, checkpoint=None):
    from backend.app.main import create_app
    return TestClient(create_app(root, "test-token", trusted_checkpoint=checkpoint),
                      base_url="http://localhost", headers={"Authorization": "Bearer test-token"})


def ingest(api, files):
    return api.post("/ingest", data={"origin": "test", "transfer_method": "copy"},
                    files=[("files[]", item) for item in files])


def seal(api, batch):
    assert batch.status_code == 201, batch.text
    ids = [f["source_file_id"] for f in batch.json()["files"]]
    res = api.post("/seal", json={"source_file_ids": ids})
    assert res.status_code == 201, res.text
    return res.json()


def benchmark(analytics, cached):
    """Compare warm query execution only, with the original indexed schema as baseline."""
    sql = """SELECT class_uid, count(*), sum(CASE WHEN status_id=2 THEN 1 ELSE 0 END)
             FROM normalized_events WHERE time >= ? AND time < ?
             GROUP BY class_uid ORDER BY class_uid"""
    start = int(START.timestamp() * 1000)
    bounds = (start, start + 86_400_000)
    with closing(sqlite3.connect(":memory:")) as baseline:
        baseline.executescript(SCHEMA.with_name("schema_v1.sql").read_text(encoding="utf-8"))
        baseline.execute("PRAGMA foreign_keys=OFF")  # No raw data needed for this test-only copy.
        baseline.executemany("INSERT INTO normalized_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             analytics.execute("SELECT * FROM normalized_events").fetchall())
        baseline.commit()
        expected = baseline.execute(sql, bounds).fetchall()
        assert sum(row[1] for row in expected) == 5015
        assert analytics.execute(sql, bounds).fetchall() == expected
        assert cached.execute(sql, bounds).fetchall() == expected
        engines = [("DuckDB/Parquet", analytics), ("DuckDB RAM", cached), ("SQLite v1", baseline)]
        times = {name: [] for name, _ in engines}
        for _ in range(11):
            engines.reverse()
            for name, engine in engines:
                t0 = perf_counter_ns()
                rows = engine.execute(sql, bounds).fetchall()
                times[name].append(perf_counter_ns() - t0)
                assert rows == expected
        print("5015 events, UTC class/status aggregation, warm median (11 runs):",
              ", ".join(f"{k} {median(v)/1e6:.6f} ms" for k, v in times.items()))


def test_case(tmp_path):
    paths = generate(tmp_path / "inputs")
    root = tmp_path / "case"
    api = client(root)
    batch = ingest(api, [(p.name, p.read_bytes()) for p in paths])
    receipt = seal(api, batch)
    assert not batch.json()["fallback_used"]
    assert api.get("/manifest").json()["manifest"] == receipt["manifest"]
    checkpoint = tmp_path / "independent.json"
    checkpoint.write_text(json.dumps(receipt["checkpoint"]))
    api = client(root, checkpoint)
    result = api.post("/verify", json={"bundle_sha256": receipt["bundle_sha256"]}).json()
    print(result)
    assert result["status"] == "PASS" and result["records"] == 5015 and result["files"] == 5
    assert ingest(api, [("later.txt", b"x")]).status_code == 409
    event_id = batch.json()["files"][-1]["sample_event_ids"][2]
    event = api.get("/events/" + event_id).json()
    assert event["metadata"]["clock_jump_ms"] == -47000
    assert event["source_tz"] == "+05:30"
    assert {"AMBIGUOUS", "ORDER_UNCERTAIN"} <= set(event["metadata"]["flags"])
    assert api.get("/events/" + event_id + "/raw").content == paths[-1].read_bytes().splitlines(True)[2]
    case = Case(root)
    with case.transaction() as db, case.analytics(db) as analytics:
        assert dict(analytics.execute("SELECT class_uid, count(*) FROM normalized_events GROUP BY class_uid")
                    .fetchall()) == {0: 4, 3002: 1256, 1007: 1252, 1001: 1252, 4001: 1251}
        assert analytics.execute("""SELECT count(*) FROM normalized_events
            WHERE json_extract_string(metadata,'$.path')=? AND json_extract_string(metadata,'$.message')=?""",
                                 ("=1+1", "<script>alert(1)</script>")).fetchone()[0] == 1
        stamp = event["time"]
        jumps = events.timeline(analytics, from_ms=stamp, to_ms=stamp+1, host="ws1", clock_jumps=True)
        assert [row["event_id"] for row in jumps] == [event_id]
        assert not events.timeline(analytics, to_ms=stamp, clock_jumps=True)
        assert len(events.timeline(analytics, class_uid=1001, search="ALERT(1)")) == 1
        assert not events.timeline(analytics, host="' OR 1=1 --")
        with case.analytics(db, materialize=True) as cached:
            assert events.timeline(cached, clock_jumps=True) == jumps
            benchmark(analytics, cached)
        assert {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")} == {
            "source_files", "audit_chain"}
        assert db.execute("SELECT count(*) FROM audit_chain").fetchone()[0] == 7
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM source_files")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE source_files SET origin='changed'")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM audit_chain")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE audit_chain SET action='bad'")


def test_multiple_batches_and_contract(tmp_path):
    api = client(tmp_path)
    assert {
        ("POST", "/ingest"), ("POST", "/seal"), ("GET", "/manifest"), ("POST", "/verify"),
        ("GET", "/events/{event_id}"), ("GET", "/events/{event_id}/raw")
    }.issubset({(method, route.path) for route in api.app.routes for method in route.methods})
    ids = []
    for name in ("first", "second"):
        response = ingest(api, [(name + ".txt", name.encode())]).json()
        assert set(response) == {"files", "fallback_used", "checkpoint"}
        source = response["files"][0]
        ids.append(source["source_file_id"])
        event = api.get("/events/" + source["sample_event_ids"][0]).json()
        assert set(event) == set(events.EVENT_SCHEMA.names) | {
            "byte_offset", "byte_length", "ordinal", "locator_kind", "sha256",
            "original_name", "source_sha256"}
        assert event["original_name"] == name + ".txt"
    # An uncommitted directory entry must never enter the query set.
    (tmp_path / "events" / "orphan.parquet").write_bytes(b"not evidence")
    case = Case(tmp_path)
    with case.transaction() as db, case.analytics(db) as analytics:
        assert {r["source_file_id"] for r in events.timeline(analytics)} == set(ids)
    assert api.post("/seal", json={"source_file_ids": ids}).status_code == 201
    assert api.post("/verify").json()["records"] == 2


def test_mixed_and_tamper(tmp_path):
    api = client(tmp_path)
    batch = ingest(api, [
        ("../../evil.txt", b"[2026-01-15T00:00:00Z] host=ws3 WARN strange\r\nno stamp"),
        ("messages.log", b"Jan 15 10:45:02 ws2 sshd[123]: accepted\n"),
        ("audit.log", b"type=CONFIG_CHANGE msg=audit(1768435200.500:13): op=remove_rule\n"),
        ("j.json", '[ {"host":"é"},\n {"host":"two"} ]'.encode()),
        ("x.csv", b'host,message\r\nws,"one\r\ntwo"\r\n'),
        ("k.jsonl", b'{"EventID":1,"provider":"Microsoft-Windows-Kernel-General",'
                    b'"timestamp":"2026-01-01T00:00:01Z","OldTime":"2026-01-01T00:00:00Z",'
                    b'"NewTime":"2026-01-01T00:00:01Z"}\n{"EventID":4612}\n')])
    seal(api, batch)
    rows = batch.json()["files"]
    assert [r["parser"] for r in rows] == ["generic_text", "syslog", "auditd", "json", "csv", "jsonl"]
    assert rows[0]["fallback_used"] and not (tmp_path.parent / "evil.txt").exists()
    first = "/events/" + rows[0]["sample_event_ids"][0]
    assert api.get(first).json()["host"] == "ws3"
    assert api.get(first).json()["metadata"]["severity"] == "WARN"
    assert api.get("/events/" + rows[-1]["sample_event_ids"][0]).json()["metadata"]["clock_jump_ms"] == 1000
    assert api.get("/events/" + rows[3]["sample_event_ids"][1] + "/raw").content == b'{"host":"two"}'
    assert api.get("/events/" + rows[4]["sample_event_ids"][0] + "/raw").content == b'ws,"one\r\ntwo"\r\n'
    case = Case(tmp_path)
    with case.transaction() as db, case.analytics(db) as analytics:
        assert [r["metadata"]["clock_change"] for r in events.timeline(analytics, clock_jumps=True)] == [
            "Kernel-General/1"]
    assert api.post("/verify", json={}).json()["status"] == "UNANCHORED"
    (tmp_path / "evidence" / rows[0]["source_file_id"]).write_bytes(b"tampered")
    assert api.post("/verify", json={}).json()["status"] == "FAIL"
    assert api.get(first + "/raw").status_code == 409


def test_rollback(tmp_path):
    api = client(tmp_path)
    assert api.get("/manifest", headers={"Authorization": "Bearer invalid"}).status_code == 401
    assert api.get("/manifest", headers={"Origin": "https://example.com"}).status_code == 403
    response = ingest(api, [("ok.log", b"message"), ("bad.evtx", b"\0")])
    assert response.status_code == 415
    for directory in ("evidence", "events", "provenance"):
        assert not list((tmp_path / directory).iterdir())
    assert api.get("/events/00000000-0000-0000-0000-000000000000").status_code == 404
    with sqlite3.connect(tmp_path / "case.sqlite3") as db:
        assert not db.execute("SELECT * FROM audit_chain").fetchall()


def test_clock_and_checkpoint(tmp_path):
    from backend.app.normalize import instant
    assert instant("2026-11-01T01:30:00", "America/New_York")[0] is None
    assert instant("2026-01-15T05:30:00+05:30")[0] == instant("2026-01-15T00:00:00Z")[0]
    api = client(tmp_path)
    receipt = seal(api, ingest(api, [("noise.txt", b"unexpected,line")]))
    checkpoint = tmp_path / "head.json"
    checkpoint.write_text(json.dumps(receipt["checkpoint"]))
    api = client(tmp_path, checkpoint)
    assert api.post("/verify").json()["status"] == "PASS"
    assert api.post("/verify").json()["checkpoint_status"] == "PREFIX_ONLY"
    part = next((tmp_path / "events").glob("*.parquet"))
    table = pq.ParquetFile(part).read()
    pq.write_table(table.set_column(table.schema.get_field_index("host"), "host", pa.array(["changed"])), part)
    assert api.post("/verify").json()["status"] == "FAIL"


@pytest.mark.parametrize("target", ["events", "provenance", "audit_chain"])
def test_single_byte_tamper(tmp_path, target):
    api = client(tmp_path)
    batch = ingest(api, [("a.log", b"hello")])
    seal(api, batch)
    src = batch.json()["files"][0]
    if target == "audit_chain":
        path = tmp_path / "case.sqlite3"
        # Simulate an offline edit of the receipt without disabling any SQL trigger.
        marker = b'"parquet_sha256":{"events":"'
        offset = path.read_bytes().index(marker) + len(marker)
    else:
        path = tmp_path / target / (src["source_file_id"] + ".parquet")
        offset = -5  # Include footer bytes even when row values would be unchanged.
    with path.open("r+b") as stream:
        stream.seek(offset, os.SEEK_END if offset < 0 else os.SEEK_SET)
        old = stream.read(1)
        stream.seek(-1, os.SEEK_CUR)
        stream.write(b"0" if old != b"0" else b"1")
    result = api.post("/verify").json()
    assert result["status"] == "FAIL" and not result["integrity_ok"]
    assert any(reason.startswith(target) for reason in result["mismatches"])
    assert api.get("/events/" + src["sample_event_ids"][0]).status_code == 409


@pytest.mark.skipif(not EVTX.is_file(), reason="Set EVTX_FIXTURE to a known-good binary")
def test_evtx(tmp_path):
    data = EVTX.read_bytes()
    api = client(tmp_path)
    batch = ingest(api, [("test.evtx", data)])
    seal(api, batch)
    result = api.post("/verify", json={}).json()
    print(result)
    assert result["integrity_ok"] and result["records"] > 0
    if hashlib.sha256(data).hexdigest() == "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d":
        assert result["records"] == 2261
    event_id = batch.json()["files"][0]["sample_event_ids"][0]
    row = api.get("/events/" + event_id).json()
    raw = api.get("/events/" + event_id + "/raw").content
    assert raw.startswith(b"**\x00\x00") and hashlib.sha256(raw).hexdigest() == row["sha256"]
