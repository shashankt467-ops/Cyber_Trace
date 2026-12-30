"""Run with python -m tests.benchmark_round3 from the repository root."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from fastapi.testclient import TestClient


def fixture(domain):
    rows = []
    for i in range(25000):
        row = dict(timestamp=1700000000000+i*4, host="bench", domain=domain, actor_user="operator")
        if domain == "auth":
            row.update(EventID=4625, target_user="operator", src_ip="192.0.2.4")
        elif domain == "process":
            row.update(process_entity_id=str(i), process_basename="worker.exe")
        elif domain == "file":
            row.update(timestamp=row["timestamp"]+1, process_entity_id=str(i), path=f"logs/{i}.txt",
                       operation="read" if i else "create")
        else:
            row.update(timestamp=row["timestamp"]+2, process_entity_id=str(i), dst_ip="192.0.2.20",
                       dst_port=443, direction="inbound" if i else "outbound")
        rows.append(json.dumps(row))
    return ("files[]", (domain+".jsonl", "\n".join(rows).encode()))


def run(root):
    os.environ["CYBERTRACE_HOME"] = str(root)
    os.environ.pop("CYBERTRACE_ADMIN_APPROVALS", None)
    os.environ.pop("CYBERTRACE_CHECKPOINT", None)
    from backend.app.main import create_app

    def timed(label, request, expected=200):
        started = perf_counter()
        response = request()
        duration = perf_counter() - started
        assert response.status_code == expected, (label, response.status_code)
        print(f"{label:25s} {duration:.3f} s", flush=True)
        return response.json()

    def client(checkpoint=None):
        app = create_app(root, "benchmark-only", trusted_checkpoint=checkpoint)
        return TestClient(app, base_url="http://localhost", headers={"Authorization": "Bearer benchmark-only"})

    files = [fixture(name) for name in ("auth", "process", "file", "network")]
    with client() as api:
        batch = timed("ingest", lambda: api.post("/ingest", files=files, data={
            "origin": "disposable benchmark", "transfer_method": "in memory"}), 201)
        assert sum(f["records"] for f in batch["files"]) == 100000
        summary = timed("triage", lambda: api.get("/cases/default/triage"))
        assert list(summary["by_domain"].values()) == [25000]*4
        login = timed("credential analysis", lambda: api.get(
            "/cases/default/correlations?attack_type=credential_access"))
        assert login["scope"]["candidate_events"] == 25000
        assert login["summary"]["active_count"] == 1
        dashboard = timed("dashboard", lambda: api.get("/cases/default/dashboard"))
        assert dashboard["correlations"]["summary"]["active_count"] == 3
        assert dashboard["open_custody"]["total_raw_events"] == 100000
        receipt = timed("seal", lambda: api.post("/seal", json={
            "source_file_ids": [f["source_file_id"] for f in batch["files"]]}), 201)
    checkpoint = root.parent / "external-checkpoint.json"
    checkpoint.write_text(json.dumps(receipt["checkpoint"]))
    with client(checkpoint) as api:
        result = timed("verify after restart", lambda: api.post("/verify", json={
            "bundle_sha256": receipt["bundle_sha256"]}))
        assert result["status"] == "PASS" and result["records"] == 100000
    print("PASS | 100,000 synthetic records across four domains")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        run(Path(directory) / "case")
