# Deterministic analysis contract

## Implemented scope

The backend loads the seven documents in `ps2.yml` at startup. Three base selections feed four fixed correlation shapes. Tune interpreter basenames, count thresholds, severity and time windows within the limits in `backend/app/profile.py`. Unsupported changes fail validation. Findings record the profile SHA-256. Changing this local file requires a backend restart. The current implementation uses raw UTC for automatic matches and exposes clock calibration as a read-only comparison.

The remaining sections describe design targets. General Sigma expressions, persisted calibration runs and review queues for all uncertain sequences are outside this implementation.

## Clock model

Store parsed UTC milliseconds in `time` and untouched source timestamp in `raw_ts_string`. Keep explicit offset or IANA zone in `source_tz`, plus origin of the assumption, precision, uncertainty, candidate instants and flags in metadata. Prefer explicit offsets, then configured source zone. Flag `AMBIGUOUS` on missing zone/year, DST fold or skipped local time, inconsistent hints or parse failure. Preserve all candidates. Without a defensible instant leave time null, show in undated lane and exclude from timed rules. Never silently use workstation time.

Segment by host and boot using source order. Parse Security [4616](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4616) and Microsoft-Windows-Kernel-General/System 1 old/new times. Record signed jump and witnesses, merge duplicate reports of the same transition, split clock segments at changes and avoid applying a jump twice. Unknown segment membership increases uncertainty. A clock adjustment alone is not evidence of tampering.

Manual offset convention is reference minus observed. For automatic alignment require at least three unique paired observations of the same operation against a trusted stream within a stable segment, e.g. identical request IDs with bounded delay. Reject reused or contradictory anchors. Use median paired difference rounded to integer ms, bound uncertainty by maximum residual plus reference uncertainty, precision and transport bound. If dispersion exceeds configured tolerance, require review. Persist mappings and anchor IDs per run. Effective time = base UTC + segment offset.

For adjacent timeline nodes and every compared pair, badge `ORDER_UNCERTAIN` if either bound is unknown or absolute effective delta ≤ sum of uncertainties. Example: 800 ms apart with ±500 ms each cannot establish order. Tie-break IDs only stabilize display. If the maximum possible span exceeds a rule window while the minimum fits, mark REVIEW. Never confirm ordered steps with overlapping intervals.

## Sigma v2 profile

Load [ps2.yml](ps2.yml) as seven safe YAML documents, three named base rules and four correlations. Follow the [Sigma correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html). Custom logsource product `cybertrace` exposes core columns plus allowlisted metadata projections `target_user` and `process_basename`. Canonicalize account scope consistently, preserve domain and tenant, lowercase executable basenames. Do not conflate login initiator with target. Missing group fields skip with diagnostics.

Reject duplicate keys/names, cycles, unknown aliases, unbounded YAML expansion and unsupported syntax. Resolve aliases per named rule before constructing tuple keys. Support equality selections with AND across fields and OR within lists, named selection conditions, fixed s/m/h/d windows and numeric eq/gt/gte/lt/lte comparisons. No eval. This is a bounded profile, not a general Sigma compiler.

Process each group by effective time then stable event ID. Maintain sliding inclusive [t−window,t] deques, evict older events first, evaluate equal-time batches together. Keep all eligible inputs including suppressed matches. Count each logical event once. Record all supporting raw IDs. Emit one finding at threshold crossing, rearm after the condition ceases, including expiry between arrivals. For absence or upper-bound conditions require explicit coverage and evaluate at declared window ends.

| Type | Match |
|---|---|
| event_count | Compare number of matching distinct logical events to threshold. Sample requires ≥5 failures per host and target within 5 minutes. |
| value_count | Maintain per-value multiplicities for condition.field, compare distinct non-null count. Remove a value when its last witness expires. |
| temporal | Require all named rules within one window in either order by default. For explicit count conditions compare distinct rule names. Sample joins login target and interpreter actor on the same host within 10 minutes. |
| temporal_ordered | Require a distinct witness for each step in listed order within one window. Retain viable partial sequences, select earliest completing provable sequence with stable tie-break. Overlapping possible sequences produce REVIEW only if no provable match. |

Apply context **after** detection. A suppression policy requires a named principal, scoped host, approved time interval, expected action and trusted tool hash or signer with a ticket and expiry. Require every relevant witness to fit. Unknown context, uncertain boundaries or unexpected destinations keep the finding visible. Store SUPPRESSED, policy ID/version, reason and witness IDs. Derive per-event tags through the finding/ref join. An active match on the same event remains active. Never suppress gap nodes or remove inputs from graph analysis.

For low-and-slow review use a configurable 24 h graph independent of short windows. Link login session → process → child interpreter → written file → execution of that artifact → egress. Use host/boot/session, process GUID or host+boot+PID+start, parent entity, observed artifact digest and flow tuple plus time. Never join on PID, common binary, user or Community ID alone. Bound traversal by time, depth and visited edges. Cite both endpoints per edge. Flag a connected interpreter, file and network sequence for review even across hours. Preserve missing edges and uncertainty, never infer intent from a signed utility.

## Gap detector pseudocode

Defaults are demo parameters. Scope Windows IDs to the relevant provider and channel. Distinguish observed logging changes from inferred coverage loss. [Microsoft lists log clear, full and error events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/other-events), [1100 can accompany ordinary shutdown](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1100), and [4719 describes a policy change](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719).

```
emit(kind, interval, witnesses, explanation, confidence):
    if no witness exists: return coverage diagnostic only
    require nonempty verified witnesses from the sealed bundle
    attach run, scope, coverage, thresholds, counts and alternatives
    persist GAP_EVENT and refs atomically, deduplicated by scope/kind/witnesses

for each primary record e:
    if Security/Eventlog 1102 or System/Eventlog 104:
        emit CLEAR_OBSERVED citing e and affected channel
    if Security/Eventlog 1101, 1104 or 1108:
        emit DROPPED, FULL or PROCESSING_ERROR respectively citing e
    if Security/Microsoft-Windows-Security-Auditing 4612:
        emit AUDIT_QUEUE_EXHAUSTED citing e (lost audits, unknown count)
    if Security/Auditing 4719:
        emit POLICY_CHANGE citing e and subcategory delta
        distinguish reduced coverage from enabled or unknown change
    if Security/Eventlog 1100:
        seek same-host Security 4608 in next 15 min using calibrated order
        if absent: emit SERVICE_STOP_NO_START citing stop and next boundary
        mark low confidence if capture ends early, reboot or order uncertain
    if auditd CONFIG_CHANGE and (audit_enabled=0 or op=remove_rule):
        emit AUDIT_DISABLED or RULE_REMOVAL citing e
        label failed or unknown result as attempted, not proven loss

for stream in Windows(host, channel, log generation) or Linux(host, boot):
    merge overlapping captures, exclude recovered records
    collapse repeated audit serials for one compound event
    segment known clears, rotations, resets and wrap before comparison
    compare consecutive distinct counters in acquisition sequence
    if next > prior+1:
        emit SEQUENCE_HOLE citing both bounds and missing ID range
        downgrade filtered exports, partial streams and reordering
    if unexplained reversal: emit COUNTER_RESET citing both bounds

for expected stream with declared full collection coverage:
    bucket complete calibrated minutes, including empty minutes
    baseline = median of previous 10 complete minute counts, frozen on drop
    if baseline >= 10 and 3 consecutive minutes each < 20% of baseline:
        emit VOLUME_DROP citing baseline records and available boundary records
        include observed counts, schedule, downtime and filtering alternatives
        merge contiguous windows until recovery

for each endpoint-attributed flow with process identity:
    search same host and boot for matching process lifetime or snapshot
    include pre-window processes, clock bounds and 2 s collection tolerance
    if none and process coverage expected:
        emit ORPHAN_FLOW citing flow and available process coverage anchors
        lower confidence for missing snapshots or partial capture
    if sensor cannot attribute process: record diagnostic, skip orphan inference
```

Use counter order for continuity and corrected time for windows. A serial hole counts unobserved identifiers, not necessarily deleted records. A missing startup outside the observation window is unresolved. A flow without process corroboration may reflect a never-enabled sensor. Never fabricate a record to cite an absence.
