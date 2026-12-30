[← CyberTrace](../README.md) · [Security review](SECURITY_REVIEW.md) · [Judge walkthrough](ROUND3.md)

# Testing CyberTrace

Run the commands from the repository root. The tests use temporary case directories. The standard suite does not need a live API or access to the workstation's event logs.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs
```

The binary EVTX test runs when `EVTX_FIXTURE` points to a file or `.venv/test-security.evtx` exists. The fixture, private evidence and local dependency caches are excluded from Git. Check the skip summary before comparing results with the [recorded run](SECURITY_REVIEW.md).

| Area | Tests |
| --- | --- |
| Ingestion, storage and verification | [Core](test_core.py) · [Migration](test_migration.py) |
| Attack sequences and gaps | [Detections](test_phase2_detection.py) · [Time, context and edge cases](test_depth.py) |
| Report citations and graph links | [Graph and reports](test_phase2_graph_report.py) |
| Search and dashboard consistency | [Explorer](test_explorer.py) · [API integration](test_backend_alignment.py) |
| Authentication and CSV safety | [Round 3 controls](test_round3.py) |

<details>
<summary><strong>Reproduce the offline Windows installation</strong></summary>

Follow the [cache preparation guide](../backend/README.md). The [rehearsal script](offline_rehearsal.py) verifies the pinned 2,261-record fixture, creates a temporary environment, checks wheel hashes, runs `pip check` and executes pytest.

```powershell
.\.venv\Scripts\python.exe -B tests/offline_rehearsal.py
```

</details>

<details>
<summary><strong>Benchmark 100,000 synthetic records</strong></summary>

The [benchmark](benchmark_round3.py) exercises ingest, classification, login analysis, dashboard generation, sealing and verification after reopening. Timings depend on the machine.

```powershell
.\.venv\Scripts\python.exe -B -m tests.benchmark_round3
```

</details>

<details>
<summary><strong>Compare with the native Windows reader</strong></summary>

Run [Windows replay](windows_replay.py) only with permission to read the local System and Application channels. It exports up to 256 records per channel into a temporary directory and reads the known Security fixture at `.venv/test-security.evtx`. The script compares both readers, prints aggregate results and removes the temporary cases.

```powershell
.\.venv\Scripts\python.exe -B -m tests.windows_replay
```

</details>
