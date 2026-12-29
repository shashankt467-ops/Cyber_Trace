# Offline fixture plan

Synthetic inputs only. No live collection. Run `python sample_data/synthetic/generate_case.py`
to regenerate the five ignored files in `sample_data/synthetic/case/`. The generator writes
5,000 routine events, ten linked attack events, one inert hostile row and four Windows records.
The Windows stream is JSONL with record IDs 100, 101, 102 and 119. The first two describe
a benign restart. The third jumps back 47 seconds in +05:30 and the last reports a log clear.
The current case starts at midnight UTC on January 15, 2026. Attack activity begins at 02:00 UTC.

## Additional planned test scenarios

| UTC on one demo day | Input | Expected observation |
|---|---|---|
| 09:00–09:04 | Security.evtx on ws1, five 4625s targeting LAB/alex | One failed_burst with five refs |
| 09:06 | auth.jsonl success targeting LAB/alex, session S | Login anchor |
| 09:08 | processes.json on ws1, powershell.exe as LAB/alex in S, GUID P | login_shell with both refs |
| 09:15 | files.csv write by P with known artifact hash H | File edge |
| 13:00 | processes.json launch of H as Q in S | Long-range execution link |
| 13:02 | flows.csv by Q plus second flow by absent Z | Graph and one qualified orphan if coverage declared |
| 13:05 | audit.log CONFIG_CHANGE op=remove_rule, successful | Rule removal witness |
| Undated | unexpected.txt unstructured message and syslog without year | Fallback and AMBIGUOUS |

Use real synthetic binary EVTX records with known byte spans. Supply full process coverage including an initial snapshot. Give each row explicit host, timezone and stable entity keys where applicable. Add an approved admin replay on ws2 and a second replay with an unexpected destination. Store a read-only expected manifest, ordered witnesses, contextual reasons and independent head alongside test expectations, outside the evidence folder.
