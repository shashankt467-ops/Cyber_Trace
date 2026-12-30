# CyberTrace backend verification

**Scope** — Local Windows x64 deployment, Python 3.12, 14 authenticated API routes, custody storage, event processing and the Python preview wrapper. This is a developer-led review with independent software checks. It carries no external auditor signature. No UI files were edited and no real log samples were added to the repository.

## Results

| Check | Result |
|---|---|
| Automated regression suite | 59 passed, including integrity, API validation, correlation, clock alignment, gap detection and export checks |
| Dependency notices | One of 30 initial pins had published notices. All 34 revised pins returned zero non-withdrawn notices at review time. |
| Wheel integrity | All 34 Windows wheels have published SHA-256 values in the [platform lock](../backend/requirements-win312.lock). |
| Independent Windows parsing | 2,773 of 2,773 records matched the native reader across three files. |
| Live case policy | Test imports, seals and verification checkpoints use disposable cases only. Working and demo cases remain open. |

### What changed

- Updated Starlette 0.50.0 to 1.11.2 and FastAPI 0.128.0 to 0.170.4. Updated the test client. Verified public release notices using [PyPI release metadata](https://docs.pypi.org/api/json/). No case data or application source is submitted to PyPI. Package notices can change after this review.
- Replaced locally repackaged wheels in the deployment cache with the official PyYAML and NetworkX releases. The offline installation requires matching wheel hashes. The lockfile must itself come from a trusted checkout.
- Rejected repeated query filters, ambiguous multipart metadata, unknown upload fields, control characters in host and time-zone hints, and inconsistent JSON body lengths. Repeated evidence files remain valid.
- Rejected duplicate keys, unexpected fields and oversized trusted checkpoint files. Checked SQLite schema trust during initialization as well as regular transactions.
- Bound graph identifiers, interpreter selections, login group choices and explorer review filters directly as query parameters.

### Static review

[Bandit](https://bandit.readthedocs.io/en/latest/) 1.9.4 ran locally on `backend/app` and `sample_data/synthetic/preview.py`. Initial scan yielded 18 flags. After changes, 12 remained with no high-severity flags, skipped checks or suppression comments. Manual disposition follows.

| Flags | Review |
|---|---|
| 2 low B105, triage | The string `password_spray` identifies a detection category. Neither occurrence is a credential. |
| 2 medium B608, correlation and gaps | The joined SQL strings are shared restart logic and literal query suffixes. The time window is a bound value. |
| 1 medium B608, custody | Legacy empty-table checks use a fixed tuple of application table names. |
| 2 medium B608, events and explorer | Optional clauses come from fixed condition lists. Search text and filter values are bound separately. |
| 3 medium B608, triage | Column names, rule predicates, account scope and joins are selected from fixed application expressions. Host and account values are parameters. |

These are manual dispositions, not a zero-warning scan. Review these sites again if the query builder changes. The linter lives in an isolated tools directory outside the application dependency set.

### Real event replay

The opt-in replay used [Windows event export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) and `Get-WinEvent` as an independent reference for the Rust-backed parser. The test compared the full multiset of record ID, event ID, channel, provider, computer and UTC millisecond timestamp. Every event was also checked against the stored raw byte range and SHA-256. Each isolated case passed triage, dashboard, report digest, sealing and anchored verification after reopening.

| Source | Records | Mismatches |
|---|---:|---:|
| Local Windows System sample | 256 | 0 |
| Local Windows Application sample | 256 | 0 |
| Existing Security EVTX fixture, pinned by hash | 2,261 | 0 |

Temporary exports and disposable cases are removed after each run. The replay verifies parsing and custody. It does not measure attack recall, false-positive rates or real Linux coverage. The samples have no independently labeled attack sequence.

## Reproduce locally

Use PowerShell from the repository root. The clean rehearsal requires the verified Windows wheel cache and the known Security fixture. Live replay additionally needs permission to read the two Windows channels and uses the latest available records.

~~~powershell
.\.venv\Scripts\python.exe -B tests/offline_rehearsal.py
.\.venv\Scripts\python.exe -B -m tests.windows_replay
~~~

To rerun the static check on this workstation, use a separate PowerShell session.

~~~powershell
$env:PYTHONPATH = (Resolve-Path .venv/round3-tools).Path
.\.venv\Scripts\python.exe -B -m bandit -r backend/app sample_data/synthetic/preview.py
~~~

## Remaining boundaries

The deployment is local and single-operator. Protect the case directory, bearer credential and independent checkpoint separately. Open cases have no final sealed manifest. A malicious administrator controlling both storage and the checkpoint is outside this trust model. No external penetration test, formal certification, public internet deployment or persistence across machine restarts is claimed.
