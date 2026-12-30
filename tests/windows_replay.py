"""Opt-in Windows replay. Private temporary exports, aggregate results only."""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
import pyarrow.parquet as pq

# Native Event Log reader as a separate reference for our Rust decoder.
NATIVE = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$path = $env:REPLAY_PATH
$channel = $env:REPLAY_CHANNEL
if ($channel -in @('System','Application')) {
    $records = @(Get-WinEvent -LogName $channel -MaxEvents 256)
    $first = [long]$records[-1].RecordId
    $last = [long]$records[0].RecordId
    if ($last - $first -gt 1024) { throw 'Unexpected log range' }
    $query = "*[System[EventRecordID >= $first and EventRecordID <= $last]]"
    & "$env:SystemRoot\System32\wevtutil.exe" epl $channel $path "/q:$query"
    if ($LASTEXITCODE) { throw 'Native export failed' }
}
$rows = @(Get-WinEvent -Path $path -Oldest | ForEach-Object {
    [PSCustomObject]@{rid=[string]$_.RecordId;code=[string]$_.Id;provider=$_.ProviderName;
        channel=$_.LogName;host=$_.MachineName;ms=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()}
})
ConvertTo-Json -Compress -InputObject $rows
"""


def reference(channel, path):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", NATIVE],
                            env=dict(os.environ, REPLAY_PATH=str(path), REPLAY_CHANNEL=channel),
                            timeout=90, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{channel}: native export or reference read failed")
    return json.loads(result.stdout.decode("utf-8-sig"))


def verify_channel(folder, channel):
    from backend.app.main import create_app

    path = folder / (channel + ".evtx")
    if channel == "Security":
        path = Path(".venv/test-security.evtx").resolve()
    expected = reference(channel, path)
    data = path.read_bytes()
    if channel == "Security":
        assert sha256(data).hexdigest() == "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"
        assert len(expected) == 2261
    else:
        assert 1 <= len(expected) <= 256
    root = folder / channel
    key = "disposable-replay"

    def client(anchor=None):
        return TestClient(create_app(root, key, trusted_checkpoint=anchor),
                          base_url="http://localhost", headers={"Authorization": "Bearer "+key})

    with client() as api:
        res = api.post("/ingest", data={"origin": "Windows", "transfer_method": "local"},
                       files=[("files[]", (path.name, data))])
        assert res.status_code == 201, (channel, res.status_code, res.json()["error"]["code"])
        source, = res.json()["files"]
        sid = source["source_file_id"]
        assert source["records"] == len(expected) and source["sha256"] == sha256(data).hexdigest()
        assert not source["fallback_used"]
        def read(kind):
            return pq.ParquetFile(root / kind / (sid + ".parquet")).read().to_pylist()

        actual = []
        for event, raw in zip(read("events"), read("provenance"), strict=True):
            meta = json.loads(event["metadata"])
            start, size = raw["byte_offset"], raw["byte_length"]
            payload = data[start:start+size]
            assert raw["event_id"] == event["event_id"] and raw["sha256"] == sha256(payload).hexdigest()
            assert int.from_bytes(payload[4:8], "little") == len(payload) == size
            actual.append(dict(rid=str(meta.get("EventRecordID")), code=str(meta.get("EventID")),
                               channel=meta.get("channel"), provider=meta.get("provider"),
                               host=event["host"], ms=event["time"]))
        # Compare multisets including multiplicity, with no raw event data in failures.
        def counts(rows, fields):
            return Counter(tuple(row[k] for k in fields) for row in rows)
        fields = tuple(expected[0])
        missing = counts(expected, fields) - counts(actual, fields)
        print(channel, len(expected), "native records,", sum(missing.values()), "mismatches", flush=True)
        if missing:
            raise ValueError({k: sum((counts(expected, [k])-counts(actual, [k])).values()) for k in fields})
        for endpoint in ("triage", "dashboard", "report"):
            res = api.get("/cases/default/"+endpoint)
            assert res.status_code == 200, (endpoint, res.status_code)
            if endpoint == "triage":
                assert res.json()["total"] == len(expected)
            elif endpoint == "report":
                assert sha256(res.content).hexdigest() == res.headers["X-Content-SHA256"]
        res = api.post("/seal", json={"source_file_ids": [sid]})
        assert res.status_code == 201
        receipt = res.json()
    anchor = folder / (channel + ".checkpoint")
    anchor.write_text(json.dumps(receipt["checkpoint"]), encoding="utf-8")
    with client(anchor) as api:
        result = api.post("/verify", json={"bundle_sha256": receipt["bundle_sha256"]}).json()
        assert result["status"] == "PASS" and result["records"] == len(expected)
        print(channel, "raw hashes, reports, seal and reopen PASS", flush=True)


if __name__ == "__main__":
    if os.name != "nt" or not __debug__:
        raise SystemExit("Run on Windows with Python assertions enabled")
    with TemporaryDirectory(prefix="cybertrace-replay-") as work:
        base = Path(work)
        os.environ["CYBERTRACE_HOME"] = str(base / "unused")
        for name in ("CYBERTRACE_ADMIN_APPROVALS", "CYBERTRACE_CHECKPOINT", "CYBERTRACE_TOKEN"):
            os.environ.pop(name, None)
        for channel in ("System", "Application", "Security"):
            verify_channel(base, channel)
