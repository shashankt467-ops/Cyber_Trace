"""Phase 1 integration tests on disposable, persistent cases."""
import hashlib
import json
import os
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sample_data.synthetic.generate_case import generate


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
    assert "ORDER_UNCERTAIN" in event["metadata"]["flags"]
    assert api.get("/events/" + event_id + "/raw").content == paths[-1].read_bytes().splitlines(True)[2]
    with sqlite3.connect(root / "case.sqlite3") as db:
        assert dict(db.execute("SELECT class_uid, count(*) FROM normalized_events GROUP BY class_uid")) == {
            0: 4, 3002: 1256, 1007: 1252, 1001: 1252, 4001: 1251}
        assert db.execute("SELECT count(*) FROM audit_chain").fetchone()[0] == 7
        assert db.execute("""SELECT count(*) FROM normalized_events
            WHERE json_extract(metadata,'$.path')=? AND json_extract(metadata,'$.message')=?""",
                          ("=1+1", "<script>alert(1)</script>")).fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM audit_chain")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE audit_chain SET action='bad'")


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
    assert not list((tmp_path / "evidence").iterdir())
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
    with sqlite3.connect(tmp_path / "case.sqlite3") as db:
        db.execute("UPDATE normalized_events SET host=?", ("changed",))
    assert api.post("/verify").json()["status"] == "FAIL"


@pytest.mark.skipif(not os.getenv("EVTX_FIXTURE"), reason="Set EVTX_FIXTURE to a known-good binary")
def test_evtx(tmp_path):
    data = Path(os.environ["EVTX_FIXTURE"]).read_bytes()
    api = client(tmp_path)
    batch = ingest(api, [("test.evtx", data)])
    seal(api, batch)
    result = api.post("/verify", json={}).json()
    print(result)
    assert result["integrity_ok"] and result["records"] > 0
    event_id = batch.json()["files"][0]["sample_event_ids"][0]
    row = api.get("/events/" + event_id).json()
    raw = api.get("/events/" + event_id + "/raw").content
    assert raw.startswith(b"**\x00\x00") and hashlib.sha256(raw).hexdigest() == row["sha256"]
