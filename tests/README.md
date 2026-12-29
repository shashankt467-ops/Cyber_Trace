# Acceptance gates

Planned tests for implementation. Run disconnected on Python 3.12 and the pinned Windows build.

Include Security 4612 audit queue exhaustion and a provider-mismatch negative case in the gap suite.

| Gate | Required assertion |
|---|---|
| Schema | Fresh migration, 16 core fields + metadata, wrong source pair, out-of-bounds span, malformed JSON, dangling or cross-owner first_ref, digest mismatch and reasonless suppression fail. Valid cited finding and gap commit. |
| Ingestion | All four domains, multiline CSV, BOM, JSON array byte spans, JSONL bad line, syslog, compound audit event, real EVTX and unknown text. Rehash every span. Missing recovery CLI produces warning. Invalid binary never becomes apparent text evidence. |
| Time | DST fold, missing year, conflicting offset, 4616 and Kernel-General 1 duplicate jump, three anchors, tied and overlapping intervals, uncertainty across pages. No false ordered claim. |
| Sigma | Parse and validate against pinned Sigma schemas. Alias mismatch, missing keys, reverse order, exact boundary and +1 ms, distinct-value expiry and duplicate files. Same bundle/config yields same witnesses after restart. |
| Context | Approved admin match stays searchable with reason. Expired ticket and mismatched target remain visible. Graph spans four hours, rejects PID reuse and still traverses suppressed inputs. |
| Gaps | Positive and benign case per detector, including 1100 with/without 4608, 4719 increasing coverage, serial repeats, filtered export, rotation, missing baseline, volume collapse, orphan and preexisting process. No invented witness. |
| Custody | UPDATE, DELETE, REPLACE, wrong predecessor and skipped sequence fail. Modify file, BLOB, normalized field, result, report or audit tail separately on disposable copies. Verify detects each against independent checkpoints. Reject uncited or unrelated summary claims. |
| Security | Test traversal, drive/UNC paths, alternate streams, junctions, encoded file URIs, SQL metacharacters, CRLF log forging, inert HTML and React text. Check CSV prefixes = + - @ tab CR LF NUL and ＝ ＋ － ＠ after whitespace, BOM, commas and quotes. Reparse CSV to assert column count and safe first characters. |
| Demo | Start with networking unavailable, ingest sealed fixture set, inspect all domain witnesses, verify, export, restart and compare. No remote request or dependence on optional AI. |
