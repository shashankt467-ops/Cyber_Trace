# CyberTrace | Round 3 demonstration

**Domain depth, security and testing** · Suggested three-minute walkthrough for two presenters. This is a rehearsal plan based on the evaluation title.

> We reconstruct what happened from login, process, file and network records. We show where the timeline is uncertain and let an investigator check each finding against the original evidence.

## 0:00–1:15 | Presenter 1 · Reconstruct the incident

1. Open [Overview](http://127.0.0.1:18129/#overview). Show **5,015 raw records, 5 active findings, 2,501 suppressed findings and 3 blind spots**. A finding can cite several records. The suppression percentage uses 2,506 rule matches as its denominator.
2. In [Log Explorer](http://127.0.0.1:18129/#explorer), choose **Filters**, enter `LAB\alex` under **Exact account**, choose **Failed login**, then **Search**. Five records match. Open one to show the UTC time, source location, raw record and SHA-256.
3. In [Report](http://127.0.0.1:18129/#report), expand **Failed logins followed by success**. The sixth citation is the successful login. The account is the observed target. These logs alone cannot identify the person using it.
4. Open [Attack Graph](http://127.0.0.1:18129/#graph). Follow the process that wrote `stage.exe`, the later execution with matching file hash, and the connection to `203.0.113.8`. Inspect an edge. Shared process IDs on the same host and matching hashes connect events across time.

## 1:15–2:00 | Presenter 1 · Explain uncertainty

- [Timeline & Gaps](http://127.0.0.1:18129/#timeline) → **Gaps only**. Event 4616 moves the clock back 47 seconds. Preserve the original +05:30 timestamp and flag uncertain ordering.
- Record IDs jump from 102 to 119. The 16 absent IDs warrant investigation. An incomplete export could also explain the gap. Event 1102 separately records a log clear.
- A 1100 stop followed by a 4608 startup after 60 seconds matches the synthetic restart policy. In [Correlations](http://127.0.0.1:18129/#correlations), enable **Include suppressed** and select **Service restart** to show why the activity was retained.
- For unfamiliar behavior, **First seen** flags new values after at least 20 comparable earlier observations. These leads require review and stay out of the report.

## 2:00–3:00 | Presenter 2 · Prove failure handling

Run this from the project root in PowerShell. The tests create disposable cases. They do not need a live server or touch the open demo.

~~~powershell
.\.venv\Scripts\python.exe -m pytest -s -v tests/test_round3.py tests/test_core.py::test_single_byte_tamper tests/test_core.py::test_rollback tests/test_backend_alignment.py::test_invalid_citations_never_export tests/test_explorer.py::test_unfamiliar_behavior_without_rule_hit
~~~

| What the judges see | What the test verifies |
|---|---|
| API controls | All 14 FastAPI routes reject missing credentials and a foreign origin. Direct API responses carry no-store and nosniff headers. |
| CSV prefix matrix | 24 inputs cover ASCII and full-width formula prefixes, control characters, whitespace and BOM. Reparsed columns remain intact. |
| Three single-byte changes | Separate edits to event data, provenance and the audit chain cause verification failure. The event endpoint rejects further reads. |
| Batch rollback | A malformed EVTX in a mixed upload leaves no partial evidence or audit entries. |
| Citation checks | Missing or altered evidence references block report generation. |
| Unfamiliar program | A new executable produces a review lead even with zero matching rules. |

**Close** · “If a finding is challenged, we can show its witnesses. If evidence changes, we block the affected output. If records are missing, we show what is uncertain.”

## Questions to expect

- **Why two databases?** DuckDB scans the Parquet event and provenance files. SQLite stores source manifests and the append-only audit chain. Both run locally.
- **Can someone rewrite the whole case?** A privileged operator could replace local storage. An independently protected checkpoint is essential for detecting a rewritten history. Call the design tamper-evident.
- **Why does the demo say UNSEALED?** The working case stays open for new evidence. The preview is read-only. Show anchored verification on a separate test case with `tests/test_core.py::test_case`. A sealed case with matching internal checks but no matching independent checkpoint is `UNANCHORED`.
- **Can you detect every new attack?** No. Known rules identify specific patterns. Novelty indicators depend on available history and coverage. An analyst must assess them.
- **How do you handle never-logged events?** Require declared coverage before flagging a volume collapse or an orphan network flow. Show `tests/test_backend_alignment.py::test_absence_requires_declared_coverage`.

## Extra evidence for questions

- **One source, several targets.** `test_distinct_targets_expiry_and_scoping` checks the five-account threshold, expiry and a focused search. A shared source IP alone cannot identify an attacker.
- **False positives.** `test_duplicate_imports_preserve_custody_without_double_counting` shows why a second copy of the same file stays visible without multiplying alerts. Deduplication applies to entire identical files under matching parser, time zone and host settings. Partially overlapping files remain separate.
- **Suppression.** `test_scoped_admin_context_and_reused_identity` checks operator authorization and process identity. `test_unambiguous_restarts_only` shows how a clock change or two stops can invalidate an otherwise benign explanation.
- **Time.** `test_paired_alignment_review_only_and_pagination` compares clocks without rewriting source timestamps. `test_clock_witnesses_and_unprovable_order` checks two observations of one jump.
- **Claim integrity.** `test_unrelated_report_claim_blocked` changes the report text while keeping genuine citations. Export must fail.

Run these scenarios with `.\.venv\Scripts\python.exe -m pytest -v tests/test_depth.py` from the repository root.

## Measured on the presentation workstation

The [backend review](SECURITY_REVIEW.md) covers 59 regression tests, a comparison against Windows' native event reader and the dependency checks. Bring the ignored `.venv/verified-wheels` cache and the EVTX fixture separately for a disconnected rehearsal.

The earlier disposable benchmark before the framework upgrade used 25,000 records per domain. Times are single-run FastAPI TestClient measurements, including response generation. They exclude fixture generation and browser rendering.

| Operation | Seconds |
|---|---:|
| Import 100,000 events | 18.045 |
| Classify all four domains | 0.989 |
| Analyze 25,000 login candidates | 0.626 |
| Return dashboard data | 1.778 |
| Seal the disposable case | 7.132 |
| Reopen and verify against a separate checkpoint | 7.100 |

The read-only demo stays open. It has 5,015 raw records, five active findings, 2,501 suppressed findings and three gaps. The graph has 11 nodes and 23 edges. The verification PASS above belongs to the separate disposable case.

## Full rehearsal

~~~powershell
$env:EVTX_FIXTURE = '.venv/test-security.evtx'
.\.venv\Scripts\python.exe -m pytest -q -rs
# Fresh temporary backend install from local wheels, fixture hash check and full suite
.\.venv\Scripts\python.exe -B tests/offline_rehearsal.py
# Optional 100,000-record timing run in a disposable case
.\.venv\Scripts\python.exe -B -m tests.benchmark_round3
~~~

Check for skipped tests. The known binary EVTX fixture has 2,261 records. Keep the offline fixture and local dependencies available on the presentation laptop.
