# Phase 1 · Backend core

From the repository root on Windows with Python 3.12. On the prepared workstation the project environment, cached wheels and test fixture are under the ignored .venv directory. Copy the wheels separately for a disconnected machine. Populate the cache on a connected machine of the same platform with `python -m pip download --only-binary=:all: -r backend/requirements.lock -d .venv/wheels`.

~~~powershell
python -m venv .venv
.venv\Scripts\python -m pip install --no-index --find-links .venv/wheels -r backend/requirements.lock
.venv\Scripts\python sample_data/synthetic/generate_case.py
$env:CYBERTRACE_HOME = Join-Path $env:LOCALAPPDATA 'CyberTrace\case01'
$env:CYBERTRACE_TOKEN = [guid]::NewGuid().ToString()
$env:CYBERTRACE_ACTOR = $env:USERNAME
.venv\Scripts\python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
~~~

Choose a fresh private directory for each case. Without a home override, the server uses .cybertrace under its working directory. All six routes require a Bearer token. Without CYBERTRACE_TOKEN access is denied. Use one local worker. Do not expose to the network.

## Smoke test without starting a server

~~~powershell
$env:EVTX_FIXTURE = '.venv/test-security.evtx'
.venv\Scripts\python -m pytest tests/test_core.py -q -s
~~~

The optional EVTX test uses the [Rust evtx project's security.evtx](https://github.com/omerbenamram/evtx/blob/master/samples/security.evtx). Leave EVTX_FIXTURE unset to skip that test if absent. Tests use temporary databases and FastAPI TestClient. They do not populate your active case.

## Requests

Send multipart POST /ingest with repeated files[] parts, origin and transfer_method. Optional source_tz accepts an IANA name or fixed offset. Optional host_hint fills missing hosts. Use files[].sample_event_ids to try GET /events/{event_id} and /raw. Binary EVTX requires traceable records. Unsupported recovery requests or inconsistent spans fail the upload atomically. Recovery and partially damaged EVTX salvage are outside this build.

POST /seal accepts a JSON object with source_file_ids containing every staged UUID exactly once. It returns the manifest, bundle_sha256 and checkpoint. GET /manifest retrieves the sealed receipt and current chain head. POST /verify accepts {} or a JSON object with the expected bundle_sha256. It checks SQLite, schema, custody, file bytes, record slices and projections offline.

Preserve the seal response's checkpoint object (seq and entry_hash) independently on trusted storage. Configure CYBERTRACE_CHECKPOINT to that JSON file before server start for anchored checks. PASS requires a match to the current head. Successful verification appends a receipt. Preserve the returned new checkpoint independently for the next check. Without a trusted current head, intact evidence returns UNANCHORED. A divergent head or mismatched bytes return FAIL. The service never rewrites the trusted file.

Phase 1 covers timestamp parsing and clock-change flags on individual records. Cross-stream order analysis and gap detection, including [Security 4612](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4612), remain in the Phase 2 specification.
