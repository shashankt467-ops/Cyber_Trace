"""Deterministic offline runtime GAP_EVENT detector over DuckDB Lean OCSF events."""
from uuid import UUID, uuid5

GAP_NAMESPACE = UUID("6e8e1b6c-9b2a-4c3f-8b1e-4d5a7f9c2e10")

# Window for pairing Security 1100 (service stop) with 4608 (startup).
SERVICE_RESTART_WINDOW_MS = 15 * 60 * 1000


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
        return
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


def detect_gaps(db, *, kind=None, host=None):
    """Scan DuckDB `normalized_events` joined with `raw_events` for forensic gaps.

    100% deterministic and read-only. Never mutates Parquet or SQLite storage.
    """
    gaps = []
    seen = set()
    benign_restarts = []

    # 1. Log-clearing events: Windows Security 1102 and System 104.
    clear_rows = db.execute(
        """SELECT n.event_id, n.source_file_id, n.host, n.time,
                  json_extract_string(n.metadata, '$.EventID') AS eid,
                  COALESCE(json_extract_string(n.metadata, '$.channel'), '') AS channel,
                  COALESCE(json_extract_string(n.metadata, '$.provider'), '') AS provider,
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM normalized_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.EventID') IN ('1102', '104')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    for row in clear_rows:
        ev_id, sid, h, t, eid, channel, provider, off, length, ord_, loc, sha = row
        chan_l = channel.lower()
        prov_l = provider.lower()
        is_sec_clear = eid == "1102" and chan_l in ("", "security") and (
            prov_l == "" or "eventlog" in prov_l
        )
        is_sys_clear = eid == "104" and chan_l in ("", "system") and (
            prov_l == "" or "eventlog" in prov_l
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

    # 2. Sensor/audit drop indicators: 4612 (queue exhausted), 1101/1104/1108.
    drop_map = {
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
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM normalized_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.EventID') IN ('4612', '1101', '1104', '1108')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    for row in drop_rows:
        ev_id, sid, h, t, eid, channel, provider, off, length, ord_, loc, sha = row
        gap_kind, explanation = drop_map[eid]
        _emit(
            gaps, seen,
            kind=gap_kind,
            host=h,
            channel=channel,
            start_ms=t,
            end_ms=t,
            confidence="high",
            explanation=explanation,
            details={"event_code": int(eid), "provider": provider, "channel": channel},
            refs=[_ref(ev_id, sid, off, length, ord_, loc, sha, "drop_indicator")],
        )

    # 3. Eventlog service stop (1100) paired with startup (4608) within 15m.
    stop_rows = db.execute(
        """WITH stops AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      json_extract_string(n.metadata, '$.channel') AS channel,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE json_extract_string(n.metadata, '$.EventID') = '1100'
           ),
           starts AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE json_extract_string(n.metadata, '$.EventID') = '4608'
           )
           SELECT s.event_id, s.source_file_id, s.host, s.time, s.channel,
                  s.byte_offset, s.byte_length, s.ordinal, s.locator_kind, s.sha256,
                  st.event_id, st.source_file_id, st.time,
                  st.byte_offset, st.byte_length, st.ordinal, st.locator_kind, st.sha256
           FROM stops s
           LEFT JOIN LATERAL (
               SELECT *
               FROM starts st
               WHERE st.host = s.host
                 AND s.time IS NOT NULL AND st.time IS NOT NULL
                 AND st.time >= s.time
                 AND st.time <= s.time + ?
               ORDER BY st.time ASC, st.event_id ASC
               LIMIT 1
           ) st ON TRUE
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
                explanation="Event logging service stopped (1100) with no matching startup (4608) within 15 minutes.",
                details={"event_code": 1100, "expected_restart_window_ms": SERVICE_RESTART_WINDOW_MS},
                refs=[_ref(s_id, s_sid, s_off, s_len, s_ord, s_loc, s_sha, "service_stop")],
            )

    # 4. Missing/discontinuous event record sequences (EventRecordID).
    seq_rows = db.execute(
        """WITH numbered AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      COALESCE(json_extract_string(n.metadata, '$.channel'), 'default') AS channel,
                      TRY_CAST(json_extract_string(n.metadata, '$.EventRecordID') AS BIGINT) AS rec_id,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE TRY_CAST(json_extract_string(n.metadata, '$.EventRecordID') AS BIGINT) IS NOT NULL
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
               WINDOW w AS (PARTITION BY host, channel ORDER BY time NULLS LAST, ordinal, event_id)
           )
           SELECT host, channel,
                  prev_event_id, prev_source_file_id, prev_time, prev_rec_id,
                  prev_byte_offset, prev_byte_length, prev_ordinal, prev_locator_kind, prev_sha256,
                  event_id, source_file_id, time, rec_id,
                  byte_offset, byte_length, ordinal, locator_kind, sha256
           FROM paired
           WHERE prev_rec_id IS NOT NULL AND rec_id != prev_rec_id + 1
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
                    f"Record sequence discontinuity on {chan}: EventRecordID jumped "
                    f"from {p_rec} to {c_rec} ({missing_count} missing IDs)."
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
                  r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
           FROM normalized_events n
           JOIN raw_events r USING (event_id, source_file_id)
           WHERE json_extract_string(n.metadata, '$.clock_change') IN ('4616', 'Kernel-General/1')
           ORDER BY n.time NULLS LAST, n.event_id"""
    ).fetchall()
    for row in jump_rows:
        (ev_id, sid, h, t, source_tz, channel, clock_change, jump_ms,
         prev_ts, new_ts, off, length, ord_, loc, sha) = row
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
            refs=[_ref(ev_id, sid, off, length, ord_, loc, sha, "clock_change")],
        )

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
