# CyberTrace

**Digital Forensics Investigation Assistant** · SECURATHON ’26 · PS2 · Cyber Defence & Threat Intelligence

[Investigate the demo](docs/CASE.md) · [Run locally](#run-locally) · [Explore the API](backend/API.md) · [Review the tests](tests/SECURITY_REVIEW.md)

CyberTrace reconstructs an incident from login, process, file and network records. Follow a finding back to the original bytes, see where evidence is missing and check whether a clock change could have altered the order of events. Analysis runs locally without a cloud service or language model.

## Investigate a case

At 02:06 UTC, a login succeeds after five failures. Almost four hours later, a process connects to a new destination. **What evidence connects the two?**

| Raw records | Active findings | Suppressed matches | Evidence gaps |
| ---: | ---: | ---: | ---: |
| 5,015 | 5 | 2,501 | 3 |

```mermaid
flowchart LR
    A["02:06 UTC<br/>Login succeeds"] -->|Session S| B["02:08<br/>PowerShell"]
    B -->|Writes| C["02:15<br/>stage.exe"]
    C -->|Same SHA-256| D["06:00<br/>Process Q"]
    D -->|Connects| E["06:02<br/>203.0.113.8"]
    classDef account fill:#103b47,stroke:#45daca,color:#e3fffa
    classDef process fill:#202d58,stroke:#84adff,color:#f0f6ff
    classDef artifact fill:#412e19,stroke:#ffc060,color:#fff2dc
    classDef remote fill:#422037,stroke:#ff83ac,color:#ffe9f2
    class A account
    class B,D process
    class C artifact
    class E remote
```

<details>
<summary><strong>Reveal the evidence behind the link</strong></summary>

The login and PowerShell launch share session `S` on `ws1`. PowerShell writes `stage.exe`. The file hash matches the program launched at 06:00, and the network record identifies the same process `Q`. This supports a sequence of activity. The logs alone cannot identify the person operating the account.

[Check the record offsets and hashes](docs/CASE.md#verify-the-evidence)

</details>

<details>
<summary><strong>Why are there three gaps?</strong></summary>

A clock adjustment moves time back 47 seconds. Security record IDs jump from 102 to 119. A separate event records a log clear. The missing IDs deserve review because incomplete collection could also explain them.

[Examine the timeline](docs/CASE.md#review-the-gaps)

</details>

The [interactive case walkthrough](docs/CASE.md) uses synthetic records. Expand the questions on GitHub or reproduce the investigation locally. Suppression counts rule matches, and one match can cite multiple records.

## Run locally

Use Windows x64, Python 3.12 and Node.js 22. Run these commands in PowerShell from the repository root. The initial setup downloads dependencies. For a disconnected workstation, prepare the [verified Python wheels](backend/README.md) and build the dashboard before going offline.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --require-hashes -r backend/requirements-win312.lock
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m sample_data.synthetic.preview
```

Open [the local dashboard](http://127.0.0.1:18129/#overview), enter the temporary token printed by the launcher, keep case `default` and select **Load case**. The read-only demo creates a disposable case. Stop it with Ctrl+C.

<details>
<summary><strong>Work with your own logs</strong></summary>

Start the API in a dedicated case directory. Keep the token private. The following example creates a fresh directory on each run.

```powershell
$env:CYBERTRACE_HOME = Join-Path $env:LOCALAPPDATA ("CyberTrace\" + [guid]::NewGuid())
$env:CYBERTRACE_TOKEN = [guid]::NewGuid().ToString()
$env:CYBERTRACE_ACTOR = $env:USERNAME
Write-Host "Case directory" $env:CYBERTRACE_HOME
Write-Host "Local access token" $env:CYBERTRACE_TOKEN
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

In a second PowerShell window run `npm.cmd --prefix frontend run dev`. Open [the local workspace](http://127.0.0.1:5173/), enter the token and load the default case. To resume a previous investigation, set `CYBERTRACE_HOME` to the saved directory before starting the API.

Keep the case open while adding logs. Sealing permanently closes ingestion. Preserve the returned checkpoint independently for [anchored verification](backend/README.md).

</details>

## How it works

| Stage | Implementation |
| --- | --- |
| [Ingest](backend/app/ingest.py) | FastAPI accepts JSON, JSONL, CSV, syslog, auditd and binary EVTX. Unknown text is marked as fallback. |
| [Normalize](backend/app/normalize.py) | A lean OCSF 1.9.0 projection keeps 16 core fields plus metadata, source time and uncertainty. |
| [Store](backend/app/events.py) | DuckDB scans Parquet partitions. Original files retain the exact bytes referenced by record offsets and hashes. |
| [Investigate](rules/ps2.yml) | Four supported Sigma correlation types, scoped suppression, gap detection and NetworkX entity links. |
| [Inspect](frontend/src/App.tsx) | React and TypeScript provide six views, including Log Explorer, Timeline & Gaps and 2D/3D attack graphs. |
| [Verify](backend/app/custody.py) | SQLite holds source manifests and a hash-chained audit ledger. A separately protected checkpoint anchors trust. |
| [Report](backend/app/report.py) | Deterministic JSON, Markdown and CSV exports link findings to their evidence. |

## Verification

The [security review](tests/SECURITY_REVIEW.md) records **59 passing tests** and a separate comparison with the Windows event reader. All **2,773 EVTX records** matched across three files. This checks parsing and custody. It does not measure detection accuracy on labeled attacks.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs
```

The binary EVTX test needs a local fixture and skips without it. The [offline rehearsal](tests/offline_rehearsal.py) requires both the verified wheel cache and the pinned fixture.

**Project guides** · [API and filters](backend/API.md) · [Detection rules](rules/analysis.md) · [Synthetic data](sample_data/README.md) · [Round 3 demonstration](tests/ROUND3.md) · [Testing](tests/README.md)
