# FastAPI contract · v1

Literal paths below, no prefix. One local case per process. Synchronous bounded requests, JSON UTF-8 unless specified. IDs are UUIDs, timestamps are UTC epoch milliseconds, hashes are 64 lowercase hex characters. Reject extra inputs, duplicate JSON keys, unknown IDs and client-supplied paths, SQL, templates, URLs or claim prose. Require a per-session bearer token, trusted loopback Host and same-origin browser requests, no wildcard CORS. Derive operator from session. Use a write lock and a consistent snapshot for seal, run, verification and export.

| Method and path | Input | Success |
|---|---|---|
| POST `/ingest` | multipart `files[]`, optional `source_tz`, `host_hint`, `recover=false`, required `origin` and `transfer_method` | 201 staged source results below |
| POST `/seal` | `{source_file_ids:[UUID]}` exactly matching staged set | 201 bundle_id, bundle_sha256, manifest, audit checkpoint |
| GET `/manifest` | none | 200 sealed manifest and digest |
| POST `/runs` | `{bundle_sha256,rule_pack,policy_id,coverage[],calibrations[]}` | 201 run_id, config_sha256, results_sha256, counts by domain, disposition and gap kind |
| GET `/runs/{run_id}/timeline` | host, class_uid, from_ms inclusive, to_ms exclusive, include_suppressed default true, cursor, limit | 200 page of EVENT and GAP_EVENT nodes |
| GET `/events/{event_id}` | none | 200 normalized row and provenance |
| GET `/events/{event_id}/raw` | none | 200 exact application/octet-stream attachment after hash check |
| GET `/runs/{run_id}/gaps` | kind, host, cursor, limit | 200 gap page |
| GET `/runs/{run_id}/findings` | disposition, rule_id, cursor, limit | 200 finding page |
| GET `/runs/{run_id}/graph` | seed_id, depth 1–4 | 200 nodes, edges with role and evidence_refs, truncated flag |
| POST `/verify` | `{bundle_sha256,run_id?,checkpoint?}` | 200 verification result even on mismatch |
| POST `/reports` | `{run_id,finding_ids:[UUID],gap_ids:[UUID],summary:"off"|"template"|"assisted"}` | 201 immutable report_id, report_sha256, claims, summary_mode, fallback_reason, checkpoint |
| GET `/reports/{report_id}/export` | format=json (default), html or csv | 200 verified attachment with server-generated name and X-Content-SHA256 |

Report IDs address canonical JSON artifacts in private storage with digests recorded in the chain. Require at least one selected node. Each export logs report and byte digests before delivery. Serialize checkpoint changes independently of the report body to avoid circular hashes.

Checkpoint workflow: seal establishes the first independent checkpoint. On a successful anchored operation, append the receipt and persist the new head to the separate operator-controlled checkpoint store before releasing the result. A failure to advance the store blocks downloads until reconciliation. Permit local ingestion, analysis and report previews with an explicit UNANCHORED label if the independent store is unavailable. Never promote a database head automatically after a mismatch.

### Ingest response example

```json
{
  "files": [{
    "source_file_id": "3ca91f73-ce57-4b1d-aba1-0da6408d153f",
    "parser": "generic_text",
    "fallback_used": true,
    "records": 2,
    "ambiguous": 1,
    "quarantined": 0,
    "recovery": "disabled",
    "warnings": ["UNKNOWN_FORMAT", "TIME_UNRESOLVED"]
  }],
  "fallback_used": true
}
```

Sniff EVTX magic first, then JSON document/JSONL, consistent CSV header and rows, auditd and syslog. Use bounded anchored patterns on remaining text or failed lines. For unexpected .log/.txt, extract optional ISO/RFC3164 timestamp, host, severity and decoded message, hash exact bytes even when no pattern matches. Preserve unparsed text as the message with null missing fields, AMBIGUOUS and decoding warnings. Mark per-event parser and fallback, per-file and aggregate flags are logical OR. No 400 for unfamiliar text. Distinguish malformed binary from text. No partial commit on fatal upload failure. Suggested caps 128 MiB/file, 512 MiB/batch and 1 MiB/text record, configurable before launch.

### Shared types

- Coverage = host, stream, start_ms, end_ms, completeness (full, filtered, unknown), boot_id if known, expected classes, process attribution and snapshot availability. Calibrations = host, segment_id, offset_ms, uncertainty_ms ≥ 0, method (manual or anchors), anchor_pairs of local and reference event IDs, reason. Manual offsets require a reason. Validate anchors against sealed bytes.
- Page = items, next_cursor or null. Default 100, maximum 500. Bind cursor to run and filters, sort by adjusted time nulls last, then kind and ID. Compute uncertainty before paging.
- EVENT = event_id, effective_ms, uncertainty_ms, badges, normalized row, dispositions and reasons. GAP_EVENT = gap_id, kind, host, start_ms, end_ms, confidence, details, evidence_refs. Finding = finding_id, rule_id, disposition, reason, claim_key, parameters, badges, evidence_refs. Each claim contains one allowlisted claim_key, typed parameters derived from witnesses, rendered text and nonempty evidence_refs.
- EvidenceRef = ref_id, event_id, source_file_id, byte_offset, byte_length, locator_kind, ordinal, sha256, role. Expand via raw join. The server creates refs. Do not trust caller-provided verification flags. Check run membership, exact span and digest, required witness roles and the rule predicate. Reject invented parameters, unsupported conclusions and unrelated citations. Insert node and refs in one transaction. Deferred first_ref enforces ownership at commit. Hash comparison in SQL alone cannot validate the original bytes.
- Error = `{"error":{"code":"UNVERIFIED_REF","request_id":"…","field":"evidence_refs"}}`. 401/403 session/origin, 404 unknown resource, 409 sealed state, stale run or integrity failure, 413 limits, 415 unsupported binary, 422 invalid contract, missing refs or unsupported rule. No input echoes, local paths or stack traces.

### Verification and reporting

For `/verify`, run SQLite integrity and foreign-key checks, compare schema and triggers with the pinned schema, recompute manifest and every original digest, verify the custody hashes of both Parquet files per source, re-slice originals and compare each record digest, check normalized coverage and seal digest, recompute contiguous audit chain including genesis and compare independently trusted checkpoints. Validate selected run config, results, citations and recorded report hashes. Detect missing files, extra rows and truncated chains. A supplied checkpoint is trusted only if independently authenticated by the operator. Return `{status,checks[],mismatches[],checked_through,checkpoint_status}` with named checks and affected IDs. FAIL on any discrepancy, UNANCHORED for internally consistent data lacking current independent head, PASS for full match. Report the checked head before recording the verification action and return the new checkpoint separately. On corruption preserve originals and record failure outside the suspect DB.

Verify before analysis, report creation and every download. Fail closed on mismatch or unavailable required checks. Label unanchored results prominently and permit only marked local previews until anchored. Revalidate every claim including summary bullets. No free-form report writer. Template mode uses fixed strings and verified values. Optional assisted mode only ranks prevalidated claim IDs with their exact ref sets, with no raw text, new prose or network access. Reject unknown, altered or uncited selections. On disabled assistance, offline operation, timeout or invalid selection use stable template ordering. Explicit `off` omits summary. Never fall back around invalid source claims.

### Round 3 output boundary

- Prefer JSON or HTML with contextual autoescaping. Render only text and fixed markup. No external resources, active links, JavaScript, user CSS, local includes or URL fetches. Deny all URI resolution including `file://` after decoding and case normalization. Inert evidence text may quote a URI. Use attachment, nosniff, no-store and CSP `default-src 'none'; sandbox` for reports.
- For every CSV cell including headings inspect original and NFKC probe, also after leading whitespace, BOM and invisible format characters. Prefix ASCII apostrophe for leading `= + - @`, full-width `＝ ＋ － ＠`, tab, CR, LF, NUL or other leading controls. Render controls as visible escapes, preserve original evidence separately. Double embedded quotes, quote every cell, delimit with commas and CRLF using a CSV writer. Test separators and injected quotes. Spreadsheet re-saving can undo protection. See [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection) and [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180).
- Resolve `EVIDENCE_DIR` first. Generate canonical UUID leaf names server-side, require `candidate.resolve().is_relative_to(EVIDENCE_DIR)` on read and write. Reject symlinks, junctions, reparse points and path changes, use private directory ACLs and exclusive creation. Never join original names into paths. Apply equivalent isolation to reports.
- Bind all SQL values including filters, use fixed allowlists for sort keys and JSON paths. Strip control characters including CR/LF, ANSI and Unicode line separators from structured log fields, cap lengths, log IDs instead of raw content. Preserve original bytes.
