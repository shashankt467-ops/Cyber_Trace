"""Deterministic offline runtime GAP_EVENT detector over DuckDB Lean OCSF events."""
from itertools import groupby
from statistics import median
from uuid import UUID, uuid5

from .restarts import RESTARTS, SERVICE_RESTART_WINDOW_MS

GAP_NAMESPACE = UUID("6e8e1b6c-9b2a-4c3f-8b1e-4d5a7f9c2e10")


def _gap_id(kind, host, channel, witness_ids):
    key = f"{kind}:{host or ''}:{channel or ''}:{','.join(sorted(witness_ids))}"
    return str(uuid5(GAP_NAMESPACE, key))


def _ref(event_id, source_file_id, byte_offset, byte_length, ordinal, locator_kind, sha256, role):
    return {
        "event_id": event_id,
        "source_file_id": source_file_id,
        "byte_offset": byte_offset,
        "byte_length": byte_length,
        "ordinal": ordinal,
        "locator_kind": locator_kind,
        "sha256": sha256,
        "role": role,
    }


def _emit(gaps, seen, kind, host, channel, start_ms, end_ms, confidence, explanation, details, refs):
    if not refs:
        raise ValueError("missing evidence")
    witness_ids = sorted({r["event_id"] for r in refs})
    dedupe_key = (kind, host or "", tuple(witness_ids))
    if dedupe_key in seen:
        return
    seen.add(dedupe_key)
    gaps.append({
        "gap_id": _gap_id(kind, host, channel, witness_ids),
        "kind": kind,
        "host": host,
        "channel": channel,
        "start_ms": start_ms,
        "end_ms": end_ms,
        "confidence": confidence,
        "explanation": explanation,
        "details": details,
        "evidence_refs": refs,
    })


def _configuration_changes(db, gaps, seen):
    rows = db.execute("""
        SELECT n.host, n.time, n.metadata->>'audit_enabled', n.metadata->>'op',
               n.metadata->>'res', n.metadata->>'message',
               n.event_id, n.source_file_id, r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
        FROM detection_events n JOIN raw_events r USING(event_id,source_file_id)
        WHERE coalesce(n.metadata->>'audit_type',n.metadata->>'type')='CONFIG_CHANGE'
    """).fetchall()
    for host, time, enabled, op, result, message, *ref in rows:
        success = (result or "").strip('"').lower() in ("1", "yes", "success")
        for matches, kind, change in (
            ((enabled or "").strip('"') == "0" or (op or "").strip('"') == "audit_enabled=0"
             or "audit_enabled=0" in (message or "").split(), "AUDIT_DISABLED", "disable auditing"),
            ((op or "").strip('"') == "remove_rule", "RULE_REMOVAL", "remove an audit rule"),
        ):
            if matches:
                outcome = "succeeded" if success else "has no confirmed success"
                _emit(gaps, seen, kind, host, "auditd", time, time, "high" if success else "low",
                      f"Audit configuration request to {change} {outcome}.",
                      {"success_confirmed": success, "result": result}, [_ref(*ref, "configuration_change")])


def _coverage_gaps(db, gaps, seen):
    # A partial export is insufficient to establish absence. These analyses
    # require explicit coverage declarations from the collector.
    flows = db.execute("""
        SELECT n.host, n.time, n.process_entity_id, n.event_id, n.source_file_id,
               r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
        FROM detection_events n JOIN raw_events r USING(event_id, source_file_id)
        WHERE n.class_uid=4001 AND n.host IS NOT NULL AND n.time IS NOT NULL
          AND n.process_entity_id IS NOT NULL AND (n.metadata->>'process_coverage')='complete'
          AND NOT EXISTS (
            SELECT 1 FROM detection_events p
            WHERE p.class_uid=1007 AND p.host=n.host AND p.process_entity_id=n.process_entity_id
              AND (p.metadata->>'boot_id') IS NOT DISTINCT FROM (n.metadata->>'boot_id')
              AND (p.time IS NULL OR p.time <= n.time + 2000))
    """).fetchall()
    for host, time, process, *ref in flows:
        _emit(gaps, seen, "ORPHAN_FLOW", host, "network", time, time, "low",
              "No matching process start in the declared coverage. The process may predate collection.",
              {"process_entity_id": process}, [_ref(*ref, "network_flow")])

    # Iterate only occupied minutes. Never expand an unbounded timestamp range.
    buckets = db.execute("""
        SELECT n.source_file_id, n.host, coalesce(n.metadata->>'channel',cast(n.class_uid AS VARCHAR)),
               floor(n.time / 60000)::BIGINT AS minute_id, count(*),
               first(n.event_id ORDER BY n.time, n.event_id), min(n.time)
        FROM detection_events n
        WHERE n.host IS NOT NULL AND n.time IS NOT NULL AND (n.metadata->>'coverage_complete')='true'
        GROUP BY 1,2,3,4 ORDER BY 1,2,3,4
    """).fetchall()
    for (source, host, channel), stream in groupby(buckets, key=lambda row: row[:3]):
        minutes = {m: (n, eid, time) for _, _, _, m, n, eid, time in stream}
        first, last = min(minutes), max(minutes)
        resume = first
        for previous in minutes:
            if previous < max(first + 9, resume) or previous + 4 > last:
                continue
            baseline = median(minutes.get(m, (0,))[0] for m in range(previous - 9, previous + 1))
            if baseline < 10:
                continue
            low = [minutes.get(m, (0,))[0] for m in range(previous + 1, previous + 4)]
            if max(low) >= baseline * .2:
                continue
            resume = next((m for m in minutes if m > previous and minutes[m][0] >= baseline * .2), last)
            witnesses = db.execute("""
                SELECT event_id,source_file_id,byte_offset,byte_length,ordinal,locator_kind,sha256
                FROM raw_events WHERE source_file_id=? AND event_id IN (?,?) ORDER BY ordinal
            """, [source, minutes[previous][1], minutes[resume][1]]).fetchall()
            _emit(gaps, seen, "VOLUME_DROP", host, channel, (previous + 1) * 60000,
                  resume * 60000, "low", "At least three minutes below 20% of the prior ten-minute median. "
                  "Check downtime and collection changes.", {"baseline": baseline, "first_three_counts": low},
                  [_ref(*row, "volume_boundary") for row in witnesses])


def detect_gaps(db, *, kind=None, host=None):
    """Scan DuckDB `normalized_events` joined with `raw_events` for forensic gaps.

    100% deterministic and read-only. Never mutates Parquet or SQLite storage.
    """
    gaps = []
    seen = set()
    benign_restarts = []
    _configuration_changes(db, gaps, seen)
    _coverage_gaps(db, gaps, seen)

    # 1. Log-clearing events: Windows Security 1102 and System 104.
    clear_rows = db.execute(
        """SELECT n.event_id, n.source_file_id, n.host, n.time,
                  json_extract_string(n.metadata, '$.EventID') AS eid,
                  COALESCE(json_extract_string(n.metadata, '$.channel'), '') AS channel,
                  COALESCE(json_extract_string(n.metadata, '$.provider'), '') AS provider,
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM detection_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.EventID') IN ('1102', '104')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    for row in clear_rows:
        ev_id, sid, h, t, eid, channel, provider, off, length, ord_, loc, sha = row
        chan_l = channel.lower()
        prov_l = provider.lower()
        is_sec_clear = eid == "1102" and chan_l in ("", "security") and (
            prov_l in ("", "eventlog", "microsoft-windows-eventlog")
        )
        is_sys_clear = eid == "104" and chan_l in ("", "system") and (
            prov_l in ("", "eventlog", "microsoft-windows-eventlog")
        )
        if not (is_sec_clear or is_sys_clear):
            continue
        affected = channel or ("Security" if eid == "1102" else "System")
        _emit(
            gaps, seen,
            kind="CLEAR_OBSERVED",
            host=h,
            channel=affected,
            start_ms=t,
            end_ms=t,
            confidence="high",
            explanation=f"Audit log clear observed (Event ID {eid}) on channel {affected}.",
            details={"event_code": int(eid), "provider": provider or None, "channel": affected},
            refs=[_ref(ev_id, sid, off, length, ord_, loc, sha, "clear_event")],
        )

    # 2. Audit loss indicators and changes to audit policy.
    drop_map = {
        "4719": ("POLICY_CHANGE", "Audit policy changed (4719). Check the affected subcategory for coverage changes."),
        "4612": ("AUDIT_QUEUE_EXHAUSTED", "Audit queue exhausted; lost audits of unknown count (Event ID 4612)."),
        "1101": ("DROPPED", "Audit events dropped by transport (Event ID 1101)."),
        "1104": ("FULL", "Security log is full (Event ID 1104)."),
        "1108": ("PROCESSING_ERROR", "Event logging service encountered a processing error (Event ID 1108)."),
    }
    drop_rows = db.execute(
        """SELECT n.event_id, n.source_file_id, n.host, n.time,
                  json_extract_string(n.metadata, '$.EventID') AS eid,
                  json_extract_string(n.metadata, '$.channel') AS channel,
                  json_extract_string(n.metadata, '$.provider') AS provider,
                  coalesce(n.metadata->>'AuditPolicyChanges', n.metadata->>'policy_change', '') AS changes,
                  coalesce(n.metadata->>'SubcategoryGuid', n.metadata->>'SubcategoryId') AS subcategory,
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM detection_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.EventID') IN ('4612', '1101', '1104', '1108', '4719')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    for row in drop_rows:
        ev_id, sid, h, t, eid, channel, provider, changes, subcategory, off, length, ord_, loc, sha = row
        if (channel or "").lower() not in ("", "security"):
            continue
        expected = "security-auditing" if eid in ("4612", "4719") else "eventlog"
        if provider and provider.lower() not in (expected, "microsoft-windows-" + expected):
            continue
        gap_kind, explanation = drop_map[eid]
        details = {"event_code": int(eid), "provider": provider, "channel": channel}
        if eid == "4719":
            # Only classify explicit changes. Numeric/localized text stays unknown.
            change = changes.lower()
            added = any(s in change for s in ("success added", "failure added", "enabled"))
            removed = any(s in change for s in ("success removed", "failure removed", "disabled"))
            effect = ("mixed" if added and removed else "increased" if added else
                      "reduced" if removed else "unknown")
            details.update(coverage_change=effect, subcategory=subcategory, change=changes)
            explanation = f"Audit policy changed (4719). Coverage change is {effect}."
        _emit(
            gaps, seen,
            kind=gap_kind,
            host=h,
            channel=channel,
            start_ms=t,
            end_ms=t,
            confidence="high",
            explanation=explanation,
            details=details,
            refs=[_ref(ev_id, sid, off, length, ord_, loc, sha,
                       "policy_change" if eid == "4719" else "drop_indicator")],
        )

    # 3. Eventlog service stop (1100) paired with startup (4608) within 15m.
    stop_rows = db.execute(
        RESTARTS + """
           SELECT s.event_id, s.source_file_id, s.host, s.time, s.metadata->>'channel',
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256,
                  st.event_id, st.source_file_id, st.time,
                  t.byte_offset, t.byte_length, t.ordinal, t.locator_kind, t.sha256
           FROM pairs p
           JOIN detection_events s ON s.event_id=p.event_id
           JOIN raw_events r ON r.event_id=p.event_id
           LEFT JOIN detection_events st ON st.event_id=p.start_id
           LEFT JOIN raw_events t ON t.event_id=p.start_id
           ORDER BY s.time NULLS LAST, s.event_id""",
        [SERVICE_RESTART_WINDOW_MS],
    ).fetchall()
    for row in stop_rows:
        (s_id, s_sid, s_host, s_time, s_chan, s_off, s_len, s_ord, s_loc, s_sha,
         st_id, st_sid, st_time, st_off, st_len, st_ord, st_loc, st_sha) = row
        if st_id is not None:
            benign_restarts.append({
                "host": s_host,
                "stop_event_id": s_id,
                "stop_sha256": s_sha,
                "start_event_id": st_id,
                "start_sha256": st_sha,
                "restart_delta_ms": st_time - s_time,
                "disposition": "SUPPRESSED_BENIGN_RESTART",
            })
        else:
            _emit(
                gaps, seen,
                kind="SERVICE_STOP_NO_START",
                host=s_host,
                channel=s_chan or "Security",
                start_ms=s_time,
                end_ms=s_time + SERVICE_RESTART_WINDOW_MS if s_time is not None else None,
                confidence="medium",
                explanation="Event logging service stopped (1100) with no unambiguous matching startup (4608) within 15 minutes.",
                details={"event_code": 1100, "expected_restart_window_ms": SERVICE_RESTART_WINDOW_MS},
                refs=[_ref(s_id, s_sid, s_off, s_len, s_ord, s_loc, s_sha, "service_stop")],
            )

    # Source order survives clock changes. Separate independent captures and boots,
    # and collapse same-serial auditd records belonging to one operation.
    seq_rows = db.execute(
        """WITH numbered AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      CASE WHEN (n.metadata->>'audit_type') IS NOT NULL THEN 'auditd'
                           ELSE coalesce(n.metadata->>'channel', 'default') END AS channel,
                      n.metadata->>'boot_id' AS boot,
                      TRY_CAST(CASE WHEN (n.metadata->>'audit_type') IS NOT NULL
                               THEN n.metadata->>'serial' ELSE n.metadata->>'EventRecordID' END AS BIGINT) AS rec_id,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM detection_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE r.recovered=0
           ),
           paired AS (
               SELECT *,
                      LAG(rec_id) OVER w AS prev_rec_id,
                      LAG(event_id) OVER w AS prev_event_id,
                      LAG(source_file_id) OVER w AS prev_source_file_id,
                      LAG(time) OVER w AS prev_time,
                      LAG(byte_offset) OVER w AS prev_byte_offset,
                      LAG(byte_length) OVER w AS prev_byte_length,
                      LAG(ordinal) OVER w AS prev_ordinal,
                      LAG(locator_kind) OVER w AS prev_locator_kind,
                      LAG(sha256) OVER w AS prev_sha256
               FROM numbered
               WHERE rec_id >= 0
               WINDOW w AS (PARTITION BY source_file_id, host, channel, boot ORDER BY ordinal, event_id)
           )
           SELECT host, channel,
                  prev_event_id, prev_source_file_id, prev_time, prev_rec_id,
                  prev_byte_offset, prev_byte_length, prev_ordinal, prev_locator_kind, prev_sha256,
                  event_id, source_file_id, time, rec_id,
                  byte_offset, byte_length, ordinal, locator_kind, sha256
           FROM paired
           WHERE prev_rec_id IS NOT NULL AND rec_id::HUGEINT - prev_rec_id NOT IN (0, 1)
           ORDER BY prev_time NULLS LAST, prev_event_id, event_id"""
    ).fetchall()
    for row in seq_rows:
        (h, chan,
         p_id, p_sid, p_time, p_rec, p_off, p_len, p_ord, p_loc, p_sha,
         c_id, c_sid, c_time, c_rec, c_off, c_len, c_ord, c_loc, c_sha) = row
        refs = [
            _ref(p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha, "boundary_before"),
            _ref(c_id, c_sid, c_off, c_len, c_ord, c_loc, c_sha, "boundary_after"),
        ]
        if c_rec > p_rec + 1:
            missing_count = c_rec - p_rec - 1
            _emit(
                gaps, seen,
                kind="SEQUENCE_HOLE",
                host=h,
                channel=chan,
                start_ms=p_time,
                end_ms=c_time,
                confidence="high",
                explanation=(
                    f"Record sequence discontinuity on {chan}: "
                    f"{'serial' if chan == 'auditd' else 'EventRecordID'} jumped "
                    f"from {p_rec} to {c_rec} ({missing_count} unobserved IDs). "
                    "Filtered or partial logs can also explain the gap."
                ),
                details={
                    "prev_record_id": p_rec,
                    "next_record_id": c_rec,
                    "missing_from": p_rec + 1,
                    "missing_to": c_rec - 1,
                    "missing_count": missing_count,
                },
                refs=refs,
            )
        elif c_rec < p_rec:
            _emit(
                gaps, seen,
                kind="COUNTER_RESET",
                host=h,
                channel=chan,
                start_ms=p_time,
                end_ms=c_time,
                confidence="medium",
                explanation=(
                    f"Record counter reversal on {chan}: EventRecordID went "
                    f"from {p_rec} back to {c_rec}."
                ),
                details={"prev_record_id": p_rec, "next_record_id": c_rec},
                refs=refs,
            )

    # 5. Clock-jump uncertainty windows (Event ID 4616 / Kernel-General 1).
    jump_rows = db.execute(
        """SELECT n.event_id, n.source_file_id, n.host, n.time, n.source_tz,
                  json_extract_string(n.metadata, '$.channel') AS channel,
                  json_extract_string(n.metadata, '$.clock_change') AS clock_change,
                  TRY_CAST(json_extract_string(n.metadata, '$.clock_jump_ms') AS BIGINT) AS jump_ms,
                  COALESCE(json_extract_string(n.metadata, '$.PreviousTime'),
                           json_extract_string(n.metadata, '$.OldTime')) AS prev_ts,
                  json_extract_string(n.metadata, '$.NewTime') AS new_ts,
                  n.metadata->>'clock_before_ms', n.metadata->>'clock_after_ms', n.metadata->>'boot_id',
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM detection_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.clock_change') IN ('4616', 'Kernel-General/1')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    transitions = {}
    for row in jump_rows:
        (ev_id, sid, h, t, source_tz, channel, clock_change, jump_ms,
         prev_ts, new_ts, before, after, boot, off, length, ord_, loc, sha) = row
        if jump_ms == 0:
            continue
        ref = _ref(ev_id, sid, off, length, ord_, loc, sha, "clock_change")
        key = (h, boot, before, after)
        if h and before and after and key in transitions:
            previous = transitions[key]
            previous["evidence_refs"].append(ref)
            previous["gap_id"] = _gap_id("CLOCK_JUMP", h, previous["channel"],
                                          [r["event_id"] for r in previous["evidence_refs"]])
            continue
        if jump_ms is not None:
            direction = "backward" if jump_ms < 0 else "forward" if jump_ms > 0 else "none"
            uncertainty_ms = abs(jump_ms)
            start_ms = t
            end_ms = t + uncertainty_ms if t is not None else None
            confidence = "high"
            explanation = (
                f"Clock jump ({clock_change}) of {jump_ms} ms ({direction}); "
                f"uncertainty window {uncertainty_ms} ms."
            )
        else:
            direction = "unknown"
            uncertainty_ms = None
            start_ms = t
            end_ms = t
            confidence = "medium"
            explanation = f"Clock change event ({clock_change}) with unresolved jump magnitude."
        _emit(
            gaps, seen,
            kind="CLOCK_JUMP",
            host=h,
            channel=channel,
            start_ms=start_ms,
            end_ms=end_ms,
            confidence=confidence,
            explanation=explanation,
            details={
                "clock_change": clock_change,
                "clock_jump_ms": jump_ms,
                "uncertainty_window_ms": uncertainty_ms,
                "direction": direction,
                "previous_time": prev_ts,
                "new_time": new_ts,
                "source_tz": source_tz,
            },
            refs=[ref],
        )
        transitions[key] = gaps[-1]

    # Deterministic ordering before filtering.
    gaps.sort(key=lambda g: (g["start_ms"] is None, g["start_ms"] or 0, g["kind"], g["host"] or "", g["gap_id"]))

    if kind is not None:
        gaps = [g for g in gaps if g["kind"] == kind]
    if host is not None:
        gaps = [g for g in gaps if g["host"] == host]

    by_kind = {}
    for g in gaps:
        by_kind[g["kind"]] = by_kind.get(g["kind"], 0) + 1

    return {
        "gaps": gaps,
        "summary": {
            "total": len(gaps),
            "by_kind": dict(sorted(by_kind.items())),
        },
        "diagnostics": {
            "benign_restarts": benign_restarts,
        },
    }
