import json

import pytest
from fastapi.testclient import TestClient

from sample_data.synthetic.generate_case import generate


URL = "/cases/default/explore"


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERTRACE_HOME", str(tmp_path / "default"))
    from backend.app.main import create_app
    with TestClient(create_app(tmp_path / "case", "local-test"), base_url="http://localhost",
                    headers={"Authorization": "Bearer local-test"}) as client:
        yield client


def ingest(api, files):
    result = api.post("/ingest", data={"origin": "test", "transfer_method": "copy"},
                      files=[("files[]", file) for file in files])
    assert result.status_code == 201, result.text
    return [f["source_file_id"] for f in result.json()["files"]]


def explore(api, **filters):
    result = api.post(URL, json=filters)
    assert result.status_code == 200, result.text
    assert result.headers["cache-control"] == "no-store"
    return result.json()


def test_case_search_and_evidence(api, tmp_path):
    paths = generate(tmp_path / "inputs")
    ids = ingest(api, [(p.name, p.read_bytes()) for p in paths])
    result = explore(api, review_only=True)
    assert (result["total"], result["review_count"]) == (5015, 4)
    assert sum(result["histogram"]["counts"]) == 4
    assert {r["observed"] for r in result["rows"]} == {"exe", "powershell.exe", "stage.exe", "203.0.113.8"}
    row = result["rows"][0]
    assert row["prior_count"] == 1250
    raw = api.get(f"/events/{row['event_id']}/raw")
    assert raw.headers["X-Content-SHA256"] == row["sha256"]
    assert json.loads(raw.content)["dst_ip"] == row["observed"]
    assert explore(api, text="203.0.113.8", from_ms=row["time"], class_uid=4001,
                   review_only=True)["rows"] == [row]
    assert explore(api, text="203.0.113.8", to_ms=row["time"])["total"] == 0
    failures = explore(api, host="WS1", code="4625", text="LAB\\alex", limit=2)
    assert failures["total"] == 5
    assert sum(failures["histogram"]["counts"]) == 5
    assert len(failures["rows"]) == 2
    assert explore(api, host="ws1", code="4625", offset=1, limit=1)["rows"] == failures["rows"][1:]
    assert explore(api, text="<script>")["total"] == 1
    assert explore(api, text="' OR 1=1 --")["total"] == 0
    receipt = api.post("/seal", json={"source_file_ids": ids}).json()
    sealed = api.post(f"/cases/{receipt['bundle_id']}/explore", json={"review_only": True})
    assert sealed.json()["rows"] == result["rows"]
    assert api.post("/verify", json={}).json()["integrity_ok"]


def test_unfamiliar_behavior_without_rule_hit(api):
    # No attack name, indicator list or known interpreter needed.
    rows = [dict(domain="process", host="pc", process_basename="editor.exe",
                 timestamp=1700000000+i) for i in range(20)]
    rows += [
        dict(domain="process", process_basename="untimed.exe"),
        dict(domain="process", timestamp=1700000019, process_basename="tied.exe"),
        dict(domain="process", timestamp=1700000021, process_basename="NewTool.exe"),
        dict(domain="process", timestamp=1700000022, process_basename="newtool.exe"),
    ]
    ingest(api, [("process.json", json.dumps(rows[::-1]).encode())])
    assert api.get("/cases/default/correlations").json()["summary"]["active_count"] == 0
    result = explore(api)
    assert result["review_count"] == 1
    assert result["histogram"]["timed"] == 23
    lead, = explore(api, review_only=True)["rows"]
    assert (lead["observed"], lead["prior_count"]) == ("newtool.exe", 21)


def test_windows_login_source_scoped_to_account(api):
    rows = [dict(EventID=4624, TargetUserName="A", IpAddress="192.0.2.1",
                 timestamp=1700000000+i) for i in range(20)]
    rows += [dict(EventID=code, TargetUserName=user, IpAddress="192.0.2.2",
                  timestamp=1700000030+i)
             for i, (code, user) in enumerate([(4624, "B"), (4625, "A"), (4624, "A")])]
    ingest(api, [("windows.json", json.dumps(rows).encode())])
    lead, = explore(api, review_only=True)["rows"]
    assert (lead["code"], lead["account"], lead["observed"]) == ("4624", "A", "192.0.2.2")
    assert lead["prior_count"] == 20


def test_empty_and_invalid_queries(api):
    assert explore(api)["rows"] == []
    assert api.post(URL, headers={"Authorization": ""}, json={}).status_code == 401
    assert api.post("/cases/unknown/explore", json={}).status_code == 404
    for query in ({"limit": 101}, {"offset": -1}, {"text": "x"*257}, {"sql": "select 1"},
                  {"class_uid": 123}, {"from_ms": 2, "to_ms": 1}):
        assert api.post(URL, json=query).status_code == 422


@pytest.mark.parametrize("folder", ["evidence", "events", "provenance"])
def test_explorer_rejects_tamper(api, tmp_path, folder):
    ingest(api, [("test.log", b"unstructured record")])
    assert explore(api)["rows"][0]["parser"] == "generic_text"
    path, = (tmp_path / "case" / folder).iterdir()
    path.write_bytes(path.read_bytes() + b"!")
    result = api.post(URL, json={})
    assert result.status_code == 409
    assert result.json()["error"]["code"] == "INTEGRITY_FAILURE"
