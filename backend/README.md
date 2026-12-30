# CyberTrace backend

From the repository root on Windows with Python 3.12. On the prepared workstation the project environment, cached wheels and test fixture are under the ignored .venv directory. Copy the wheels separately for a disconnected machine. Populate the cache on a connected machine of the same platform with `python -m pip download --only-binary=:all: --require-hashes -r backend/requirements-win312.lock -d .venv/verified-wheels`.

~~~powershell
python -m venv .venv
.venv\Scripts\python -m pip install --no-index --find-links .venv/verified-wheels --require-hashes --only-binary=:all: -r backend/requirements-win312.lock
.venv\Scripts\python sample_data/synthetic/generate_case.py
$env:CYBERTRACE_HOME = Join-Path $env:LOCALAPPDATA 'CyberTrace\case01'
$env:CYBERTRACE_TOKEN = [guid]::NewGuid().ToString()
$env:CYBERTRACE_ACTOR = $env:USERNAME
.venv\Scripts\python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
~~~

Choose a fresh private directory for each case. Without a home override, the server uses .cybertrace under its working directory. All 14 API routes require a Bearer token. Without CYBERTRACE_TOKEN access is denied. Use one local worker. Do not expose to the network.

## Case storage

- SQLite holds immutable source manifests and the append-only custody chain. The seal and checkpoint history live in that chain.
- Each source UUID identifies the original bytes in `evidence/<uuid>`, a typed Lean OCSF projection in `events/<uuid>.parquet` and the exact byte offsets, lengths and record hashes in `provenance/<uuid>.parquet`.
- Ingest flushes both partitions before committing their SHA-256 hashes to the chain. Failed requests roll back the batch. After a hard interruption, unregistered files may remain on disk. DuckDB only reads paths registered in validated receipts.
- Embedded DuckDB reads the two Parquet sets as normalized_events and raw_events. Each analytics session checks the chain and partition hashes before opening the views. Extension downloads and external paths are disabled.
- For internal queries, open `case.transaction() as db` and `case.analytics(db) as analytics` together. `events.timeline(analytics, from_ms=start, to_ms=end, clock_jumps=True)` uses a half-open UTC interval. Host, class_uid and literal metadata search filters are optional. Use `materialize=True` on the analytics context for repeated scans when the projection fits in RAM. The session releases that copy on close.

## Existing SQLite cases

Empty v1 databases upgrade on first open. Stop the old server before migrating a populated Phase 1 case. Use a fresh destination with an existing parent outside the source directory.

~~~powershell
.venv\Scripts\python -m backend.app.migrate C:\Cases\original C:\Cases\hybrid
~~~

The command reads the original case in read-only mode and checks the copied evidence against the original digests before publishing the destination. It preserves event IDs, the original seal and the chain, then appends a storage_upgrade receipt. It rejects cases with later-phase analysis results. Compare the printed previous head with the independently trusted checkpoint before trusting the new checkpoint. Save the new checkpoint separately and point CYBERTRACE_HOME and CYBERTRACE_CHECKPOINT at the new case and checkpoint.

## Smoke test without starting a server

~~~powershell
$env:EVTX_FIXTURE = '.venv/test-security.evtx'
.venv\Scripts\python -m pytest -q -s
~~~

The optional EVTX test uses the [Rust evtx project's security.evtx](https://github.com/omerbenamram/evtx/blob/master/samples/security.evtx). Leave EVTX_FIXTURE unset to skip that test if absent. Tests use temporary databases and FastAPI TestClient. They do not populate your active case.

The timing test runs the same UTC class and status aggregation on 5,015 events in DuckDB over Parquet, a session-local DuckDB table and the original indexed SQLite schema in memory. It checks result equality and prints median query time over 11 warm runs. This excludes ingestion, session setup, materialization, integrity checks and HTTP overhead.

## Requests

Send multipart POST /ingest with repeated files[] parts, origin and transfer_method. Optional source_tz accepts an IANA name or fixed offset. Optional host_hint fills missing hosts. Use files[].sample_event_ids to try GET /events/{event_id} and /raw. Binary EVTX requires traceable records. Unsupported recovery requests or inconsistent spans fail the upload atomically. Recovery and partially damaged EVTX salvage are outside this build.

POST /seal accepts a JSON object with source_file_ids containing every staged UUID exactly once. It returns the manifest, bundle_sha256 and checkpoint. GET /manifest retrieves the sealed receipt and current chain head. POST /verify accepts {} or a JSON object with the expected bundle_sha256. It checks SQLite, schema, custody, file bytes, record slices and projections offline.

Preserve the seal response's checkpoint object (seq and entry_hash) independently on trusted storage. Configure CYBERTRACE_CHECKPOINT to that JSON file before server start for anchored checks. PASS requires a match to the current head. Successful verification appends a receipt. Preserve the returned new checkpoint independently for the next check. Without a trusted current head, intact evidence returns UNANCHORED. A divergent head or mismatched bytes return FAIL. The service never rewrites the trusted file.

## Round 3 investigation controls

Compare host clocks with the read-only alignment endpoint described in [API.md](API.md). Review clock jumps, service stops and missing records in the gaps endpoint. A gap is a reason to investigate. It does not establish intentional deletion.

Every import remains in custody and search. Detections count a byte-identical capture only once when the parser, version, time zone and host hint match. The demo suppressions require pinned input hashes. Routine administrative network activity can be tagged separately by setting `CYBERTRACE_ADMIN_APPROVALS` before startup. Supply a local JSON array of up to 100 objects with unique `ticket`, exact `host`, `account`, lowercase `tool_sha256`, `dst_ip`, integer `dst_port`, `start_ms` and exclusive `expires_ms`. Both events must fall inside the approved window and agree on the account. Only explicit outbound traffic qualifies. Invalid settings leave the findings active.

The [Round 3 rehearsal](../tests/ROUND3.md) includes an offline install test and an optional 100,000-event benchmark. Both use disposable cases.
