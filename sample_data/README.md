[← CyberTrace](../README.md) · [Investigate the case](../docs/CASE.md)

# Synthetic case · 15 January 2026

The [generator](synthetic/generate_case.py) creates 5,015 inert records across five files. Run it from the repository root to regenerate `sample_data/synthetic/case/`. The output folder is ignored by Git.

```powershell
.\.venv\Scripts\python.exe sample_data/synthetic/generate_case.py
```

| File | Records | What to investigate |
| --- | ---: | --- |
| `auth.json` | 1,256 | Five login failures followed by success |
| `process.csv` | 1,252 | PowerShell and a later executable launch |
| `file.csv` | 1,252 | File creation and an inert export-safety test |
| `network.json` | 1,251 | Process-linked destination on port 443 |
| `windows.jsonl` | 4 | Restart, clock adjustment, record gap and log clear |

The [read-only launcher](synthetic/preview.py) generates its own copy in a temporary directory. Use it to explore the synthetic case without importing data into an investigation. Avoid opening untrusted source CSVs in a spreadsheet. The generated file intentionally includes a formula-like value to exercise export protection.
