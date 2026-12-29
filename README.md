# CyberTrace | SECURATHON’26 PS2

**Offline Forensic Timeline, Gap Detection & Attack Graph Platform · zero AI/LLM inside the forensic engine**

CyberTrace ingests multi-source security logs into immutable Apache Parquet partitions indexed by DuckDB, anchors every custody transition in an append-only SQLite SHA-256 `audit_chain`, detects forensic blind spots (`GAP_EVENT`), runs parameterized Sigma v2-to-DuckDB SQL correlations, builds a deterministic NetworkX attack graph, and serves an interactive React + TypeScript + React Flow SOC console with evidence-locked exports (`JSON`, `Markdown`, and OWASP-safe `CSV`).

**Zero LLM / AI inside CyberTrace:** All normalization, gap detection, rule correlation, graph construction, custody verification, and report generation are 100% offline and deterministic. Every claim, edge, and gap cites exact `event_id` and SHA-256 evidence hashes.

## Production Stack

| Layer | Technology |
| --- | --- |
| Backend API | Python 3.12, FastAPI, Uvicorn |
| Event Analytics | DuckDB + Apache Parquet (Lean OCSF v1.9.0) |
| Custody Ledger | SQLite (strictly append-only SHA-256 `audit_chain` + `source_files`) |
| EVTX Parsing | `evtx` (`pyevtx-rs`) with exact binary span indexing |
| Correlation Engine | Modular Sigma v2-to-DuckDB SQL (`backend/app/correlate.py`) |
| Gap Detection | Deterministic runtime `GAP_EVENT` scanner (`backend/app/gaps.py`) |
| Attack Graph | NetworkX `MultiDiGraph` (`backend/app/graph.py`) |
| Report Exporter | JSON, Markdown & OWASP-safe RFC 4180 CSV (`backend/app/report.py`) |
| Frontend UI | React 19, TypeScript, Tailwind CSS v4, Vite, `@xyflow/react` (React Flow), `lucide-react` |

## Local Startup (Two Commands)

1. **Start Backend (FastAPI on `http://127.0.0.1:8000`):**
   ```powershell
   $env:CYBERTRACE_TOKEN = "local-dev-token"
   .\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
2. **Start Frontend (Vite on `http://127.0.0.1:5173`):**
   ```powershell
   cd frontend; npm run dev
   ```
3. Open `http://127.0.0.1:5173`, enter `local-dev-token` in the top-right `CYBERTRACE_TOKEN` field, and click **Load Case**.

### API Endpoints
- Phase 1 custody & evidence: `POST /ingest`, `POST /seal`, `GET /manifest`, `POST /verify`, `GET /events/{event_id}`, `GET /events/{event_id}/raw`
- Phase 2 detection, graph & reports: `GET /cases/{case_id}/gaps`, `GET /cases/{case_id}/correlations`, `GET /cases/{case_id}/graph`, `GET /cases/{case_id}/report?format=json|md|csv`

[Backend guide](backend/README.md) · [SQLite DDL](backend/schema.sql) · [REST contract](backend/API.md) · [Detection and gap logic](rules/analysis.md) · [Sigma YAML](rules/ps2.yml) · [Acceptance plan](tests/README.md) · [Fixture plan](sample_data/README.md) · [UI contract](frontend/README.md)

## Target monorepo

The tree describes the target build. Phase 1 uses flat modules under backend/app.

```
/backend       Python 3.12, FastAPI, DuckDB, Parquet, SQLite, evtx (pyevtx-rs)
  schema.sql   API.md
  app/
    ingest/    sniff, json, csv, syslog, auditd, evtx, fallback
    evidence/  storage, provenance, manifest, audit, verify
    analysis/  mapping, clocks, sigma, gaps, graph, context
    api/       contracts, routes, security
    reports/   claims, summary, renderers
/frontend      React, TypeScript, Tailwind, Vite
  src/         api, timeline, evidence, graph, reports
/rules         ps2.yml, analysis.md, mappings/, policy/
/sample_data   synthetic/, expected/
/tests         fixtures/, schema/, api/, detection/, security/, e2e/
```

Use one sealed bundle per case directory with a single local writer. Keep originals, Parquet, SQLite, manifests and exports outside the web root and repository. Build a local wheelhouse, pinned Windows tzdata, dependency cache, compiled UI, rule pack and optional recovery binary before going offline. Serve UI and API from loopback, same origin. No CDN, telemetry, hosted model or runtime downloads.

## Evidence lifecycle

1. Record operator, acquisition UTC, source description, transfer method, original name, size, SHA-256 and parser/version. Stream to exclusive server UUID files, preserve unchanged originals, work on copies. Preserve duplicate submissions with distinct source IDs. Mark exact duplicates and select one analysis representative per identical file with identical source context. Never deduplicate by message alone.
2. Preserve exact record bytes in original files. The DuckDB `raw_events` view indexes those bytes with offsets, lengths and hashes. Offsets start at zero, lengths count bytes, line or logical record ordinals start at one. Include terminating delimiters for line formats and CSV rows, including embedded newlines. For JSON arrays use original element spans excluding separators. Retain headers, BOMs and inter-record whitespace in the original. Hash bytes before decoding. Map one raw record to one normalized row, preserving malformed text as unknown. Never store raw blobs or serialized source objects in metadata.
3. For EVTX, validate file/chunk boundaries and record size, signature and trailing size. Pair the original binary span with the [evtx decoder](https://pypi.org/project/evtx/) by chunk, record identity and timestamp, checking uniqueness. XML/JSON output is a projection. Quarantine ambiguous or unreadable spans with diagnostics in source details. Optional [evtx_dump recovery](https://github.com/omerbenamram/evtx) uses a pinned executable after checking local help for `--recover-records`, fixed argv on a read-only copy, no shell, bounded output/time. Admit only traceable new spans with `recovered=1`. Exclude recovered rows from continuity tests and default counts. Report unsupported recovery explicitly.
4. Seal a manifest of version, bundle UUID and all source rows sorted by source UUID, including acquisition details, parsing options, counts and warnings. Use RFC 8785 canonical JSON UTF-8 throughout hashing, safe integers only, no duplicate keys. Bundle SHA-256 covers this manifest without its digest. Record a separate digest of sorted raw descriptors and normalized rows in the seal audit entry. Retain the manifest and trusted checkpoint separately on operator-controlled read-only media.
5. Use `BEGIN IMMEDIATE` for each mutation plus custody entry. Enable foreign keys and recursive triggers on **each** connection. Hash the canonical object of seq, utc_ms, actor, action, parsed details and prev_hash, starting with 64 zeroes. Explicit contiguous sequence, lowercase hex SHA-256. Log acquisition, handoffs, recovery, seal, calibration, analysis, verification and export with relevant object digests. Record run config and sorted result digests including references. Store latest sequence and head hash independently after each checkpoint. SQLite link triggers cannot compute SHA-256 or prevent privileged database replacement. Without a trusted external head, report only internal consistency.
6. Pin schema, parser, timezone database, mapping, rules, suppression policy, coverage and calibration versions/digests in each immutable run config. Sort sets before hashing. Stable event IDs derive from bundle namespace, source UUID and span. Derive match keys from rule, group and sorted witnesses. Compare semantic results excluding run IDs and execution timestamps on replay. Never change base timestamps to calibrate.

The custody plan follows the evidence handling scope of [ISO/IEC 27037](https://www.iso.org/standard/44381.html). It does not certify collection procedures or establish authenticity before acquisition.

## Lean storage projection

Pin [OCSF v1.9.0](https://github.com/ocsf/ocsf-schema/tree/v1.9.0) locally. This is an indexed projection, with 16 scalar columns plus metadata. It does not claim full OCSF interchange validation. `event_id` is internal. Preserve Windows EventID, provider, channel, EventRecordID, audit serial, boot ID and source-specific fields in metadata.

| Domain | Category / class | Typical input | Additional metadata |
|---|---|---|---|
| Login | 3 / 3002 Authentication | Security 4624/4625, sshd | target_user, session, src_ip |
| File | 1 / 1001 File Activity | Sysmon 11, audit PATH | path, operation, process GUID |
| Running programs | 1 / 1007 Process Activity | Sysmon 1, Security 4688, EXECVE | process_basename, PID, start, signer |
| Network | 4 / 4001 Network Activity | Sysmon 3, structured flows | endpoints, transport, direction |

Use class-specific activities, login and launch = 1, unknown = 0. Status 0 unknown, 1 success, 2 failure, 99 other. Type = 100 × class + activity. Unmapped records use local zeros with original semantics in metadata. `file_hash_sha256` describes the observed artifact, never the evidence record. Preserve or derive Community ID v1 only from a sufficient tuple with pinned seed. Null means unknown. Group related audit records by host, boot, timestamp and serial, citing each contributing span.

## Four build phases

| Hours | Git branch | Exit gate |
|---|---|---|
| 00–07 | `feat/backend-core` | Offline bootstrap, DDL, safe ingest, all four projections, timestamps, manifest, custody and verification on one bundle |
| 07–14 | `feat/correlation-gaps` | Immutable runs, alignment, four Sigma operators, suppression, graph, gap witnesses and citation rejection |
| 14–19 | `feat/frontend-ui` | Linked timeline, raw drill-down, verification, deterministic reports and safe downloads |
| 19–24 | `feat/security-tests` | Negative tests, tamper replay, disconnected clean start, freeze demo pack and rehearse |

Branch from the last accepted integration commit. Merge after each gate. Keep the optional summarizer disabled for the baseline demo. Security controls start with their owning phase.
