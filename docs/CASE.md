[← CyberTrace](../README.md) · [Run the demo](../README.md#run-locally) · [Open the generator](../sample_data/synthetic/generate_case.py)

# Case 01 · The four-hour trail

**15 January 2026** · **Workstation `ws1`** · **Synthetic evidence** · **All times UTC**

An analyst sees a connection to `203.0.113.8:443` at 06:02. Earlier, the same workstation recorded several failed logins. Start with the network record and work backwards. Expand each question to check your reasoning.

[Trace the process](#trace-the-process) → [Review the gaps](#review-the-gaps) → [Verify the evidence](#verify-the-evidence) → [Write the finding](#write-the-finding)

## Trace the process

| UTC | Source | Observation |
| --- | --- | --- |
| 06:02 | `network.json` | Process `Q` connects to `203.0.113.8:443`. |
| 06:00 | `process.csv` | `stage.exe` starts as `Q` with parent `P`. |
| 02:15 | `file.csv` | `P` creates a file named `stage.exe`. |
| 02:08 | `process.csv` | `powershell.exe` starts as `P` in session `S`. |
| 02:06 | `auth.json` | Account `LAB\alex` signs in from `198.51.100.7`. |
| 02:00–02:04 | `auth.json` | Five failed attempts target that account from the same IP. |

<details>
<summary><strong>1 · Is the filename enough to link the two events?</strong></summary>

No. Compare the artifact SHA-256 in the file creation and process start records. Both contain the value below. The parent relationship provides additional evidence.

```text
169e73adeeb9ee2cbf78b5878c95ebef88d580774a6005a367c8e35458658027
```

The file and process records have different record hashes because they describe different actions.

</details>

<details>
<summary><strong>2 · What ties the process to the login?</strong></summary>

The account, host and session `S` match. PowerShell starts two minutes after the successful login. The earlier failed attempts provide context. A shared account alone would be weaker evidence.

In the local demo, search Log Explorer for `4625`. Inspect the five failed attempts, then compare the successful `4624` event with the process start.

</details>

<details>
<summary><strong>3 · Which signal should an analyst review first?</strong></summary>

Follow process `Q` to its network destination in the Attack Graph. Inspect the underlying event before interpreting the connection. The connection record establishes an observed endpoint. It contains no proof of what data was transferred.

The explorer's first-seen indicator depends on available history. A new destination can be legitimate, and a familiar one can still merit review.

</details>

## Review the gaps

<details>
<summary><strong>4 · Why does the service stop stay out of the active findings?</strong></summary>

At 01:48:20, Windows event 1100 records a stop. Event 4608 records startup one minute later. The pair matches the restart policy. Both records remain available for review.

</details>

<details>
<summary><strong>5 · Which three signals deserve further investigation?</strong></summary>

| Signal | Evidence | Interpretation |
| --- | --- | --- |
| `CLOCK_JUMP` | Event 4616 at 01:56:40, original offset `+05:30` | The clock moved back 47 seconds. Nearby event order may be uncertain. |
| `SEQUENCE_HOLE` | Record ID 102 followed by 119 | IDs 103–118 are absent from this export. Collection could be incomplete. |
| `CLEAR_OBSERVED` | Event 1102 at 06:06:40 | A security log clear was recorded. The record alone does not establish who caused the missing IDs. |

</details>

## Verify the evidence

The generated `network.json` contains a 205-byte record beginning at zero-based byte offset 280144. This example regenerates the demo in a temporary directory and checks that specific span. Run from the repository root in PowerShell.

```powershell
@'
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from sample_data.synthetic.generate_case import generate

with TemporaryDirectory() as folder:
    generate(Path(folder))
    source = (Path(folder) / "network.json").read_bytes()
    record = source[280144:280144 + 205]
    print(record.decode("utf-8"))
    print(sha256(record).hexdigest())
'@ | .\.venv\Scripts\python.exe -B -
```

<details>
<summary><strong>6 · Compare your result with the expected record hash</strong></summary>

```text
dbd28d5c08f2cc1e6b79df0e04a98dc994b391418f2da83c78f065ff3b9a7960
```

This checks a single record against the published synthetic fixture. A full investigation also needs source hashes, a sealed manifest and an independently protected checkpoint. The read-only demo remains open.

</details>

## Write the finding

<details>
<summary><strong>7 · Reveal a defensible conclusion</strong></summary>

Five failed attempts preceded a successful login for `LAB\alex` on `ws1`. The same session launched PowerShell. The created file's hash matches the process later observed connecting to `203.0.113.8:443`. The operator's identity, intent and transferred content remain unknown.

For a case report, use the application's verified citations. The example above describes the synthetic scenario only.

</details>

[Back to CyberTrace](../README.md) · [How the rules work](../rules/analysis.md) · [Read the security review](../tests/SECURITY_REVIEW.md)
