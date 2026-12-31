"""Deterministic Sigma v2-to-DuckDB SQL correlation engine.

Executes modular Sigma-style correlation rules directly via parameterized DuckDB SQL
over `normalized_events` joined with `raw_events`. Zero LLM/AI, zero Python row-by-row
scans of the full event table, and never mutates Parquet or SQLite storage.
"""
from uuid import UUID, uuid5

FINDING_NAMESPACE = UUID("8b7d4e21-3c9f-4a62-9e55-1f0d2b8a4c73")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

# Modular Sigma v2-style correlation rule specifications.
SIGMA_CORRELATION_RULES = [
    {
        "id": "brute_force_then_success",
        "title": "Brute Force Failed Logins Followed by Successful Login",
        "level": "high",
        "mitre": ["T1110", "T1110.001"],
        "correlation": {
            "type": "temporal_ordered",
            "rules": ["login_fail", "login_ok"],
            "group-by": ["host", "target_user"],
            "timespan_ms": 5 * 60 * 1000,
            "followup_ms": 10 * 60 * 1000,
            "min_failures": 5,
        },
    },
    {
        "id": "suspicious_powershell_chain",
        "title": "Login Followed by Script Interpreter Launch Chain",
        "level": "high",
        "mitre": ["T1059", "T1059.001"],
        "correlation": {
            "type": "temporal",
            "rules": ["login_ok", "interpreter_start"],
            "aliases": {
                "principal": {
                    "login_ok": "target_user",
                    "interpreter_start": "actor_user",
                }
            },
            "group-by": ["host", "principal"],
            "timespan_ms": 10 * 60 * 1000,
            "basenames": ["powershell.exe", "pwsh.exe", "bash"],
        },
    },
    {
        "id": "process_file_modification",
        "title": "Process-to-File Modification Link",
        "level": "medium",
        "mitre": ["T1105", "T1059"],
        "correlation": {
            "type": "entity_join",
            "rules": ["process_start", "file_event"],
            "group-by": ["host", "process_entity_id"],
            "timespan_ms": 24 * 60 * 60 * 1000,
        },
    },
    {
        "id": "process_outbound_network",
        "title": "Process-to-Outbound Network Connection",
        "level": "medium",
        "mitre": ["T1071", "T1041"],
        "correlation": {
            "type": "entity_join",
            "rules": ["process_start", "network_flow"],
            "group-by": ["host", "process_entity_id"],
            "timespan_ms": 24 * 60 * 60 * 1000,
        },
    },
    {
        "id": "benign_service_restart",
        "title": "Eventlog Service Stop Followed by Timely Startup",
        "level": "informational",
        "mitre": [],
        "correlation": {
            "type": "temporal_ordered",
            "rules": ["service_stop_1100", "service_start_4608"],
            "group-by": ["host"],
            "timespan_ms": 15 * 60 * 1000,
        },
    },
]

# Post-detection suppression policies. Applied ONLY after SQL detection;
# raw events in Parquet/SQLite are never modified or dropped.
SUPPRESSION_POLICY = {
    "routine_editor_file": {
        "policy_id": "POL-ROUTINE-EDITOR-FILE-001",
        "version": "1",
        "reason": "Verified routine editor.exe file write inside notes/ on managed desk-* host.",
        "process_basenames": ("editor.exe",),
        "path_prefix": "notes/",
        "host_prefix": "desk-",
        "entity_prefix": "routine-",
    },
    "routine_intranet_egress": {
        "policy_id": "POL-ROUTINE-NET-001",
        "version": "1",
        "reason": "Verified routine editor.exe connection to internal RFC 5737 service 192.0.2.20:443.",
        "process_basenames": ("editor.exe",),
        "internal_dst_ips": ("192.0.2.20",),
        "host_prefix": "desk-",
        "entity_prefix": "routine-",
    },
    "benign_service_restart": {
        "policy_id": "POL-BENIGN-RESTART-001",
        "version": "1",
        "reason": "Security Eventlog stop (1100) followed by startup (4608) within 15m restart window.",
    },
}


def _finding_id(rule_id, witness_ids):
    return str(uuid5(FINDING_NAMESPACE, f"{rule_id}:{','.join(sorted(witness_ids))}"))


def _ref_from_tuple(event_id, source_file_id, byte_offset, byte_length, ordinal, locator_kind, sha256, role):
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


def _make_finding(rule, disposition, first_seen_ms, last_seen_ms, claim_key, summary,
                  parameters, refs, suppression=None):
    witness_ids = sorted({r["event_id"] for r in refs})
    return {
        "finding_id": _finding_id(rule["id"], witness_ids),
        "rule_id": rule["id"],
        "title": rule["title"],
        "level": rule["level"],
        "mitre": list(rule["mitre"]),
        "disposition": disposition,
        "first_seen_ms": first_seen_ms,
        "last_seen_ms": last_seen_ms,
        "claim_key": claim_key,
        "summary": summary,
        "parameters": parameters,
        "suppression": suppression,
        "evidence_refs": refs,
    }


def _run_brute_force_then_success(db, rule):
    cfg = rule["correlation"]
    timespan_ms = cfg["timespan_ms"]
    followup_ms = cfg["followup_ms"]
    min_failures = cfg["min_failures"]

    rows = db.execute(
        """WITH fails AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      json_extract_string(n.metadata, '$.target_user') AS target_user,
                      json_extract_string(n.metadata, '$.src_ip') AS src_ip,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 3002 AND n.activity_id = 1 AND n.status_id = 2
                 AND n.time IS NOT NULL
                 AND json_extract_string(n.metadata, '$.target_user') IS NOT NULL
           ),
           bursts AS (
               SELECT f1.host, f1.target_user,
                      f1.event_id AS anchor_fail_id,
                      f1.time AS burst_end_ms,
                      MIN(f2.time) AS burst_start_ms,
                      COUNT(DISTINCT f2.event_id) AS fail_count,
                      LIST({
                          'event_id': f2.event_id,
                          'source_file_id': f2.source_file_id,
                          'byte_offset': f2.byte_offset,
                          'byte_length': f2.byte_length,
                          'ordinal': f2.ordinal,
                          'locator_kind': f2.locator_kind,
                          'sha256': f2.sha256,
                          'role': 'failed_login'
                      } ORDER BY f2.time, f2.event_id) AS fail_refs
               FROM fails f1
               JOIN fails f2
                 ON f1.host = f2.host
                AND f1.target_user = f2.target_user
                AND f2.time >= f1.time - ?
                AND f2.time <= f1.time
               GROUP BY f1.host, f1.target_user, f1.event_id, f1.time
               HAVING COUNT(DISTINCT f2.event_id) >= ?
           ),
           successes AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      json_extract_string(n.metadata, '$.target_user') AS target_user,
                      json_extract_string(n.metadata, '$.src_ip') AS src_ip,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 3002 AND n.activity_id = 1 AND n.status_id = 1
                 AND n.time IS NOT NULL
                 AND json_extract_string(n.metadata, '$.target_user') IS NOT NULL
           )
           SELECT b.host, b.target_user, b.burst_start_ms, b.burst_end_ms, b.fail_count, b.fail_refs,
                  s.event_id, s.source_file_id, s.time, s.src_ip,
                  s.byte_offset, s.byte_length, s.ordinal, s.locator_kind, s.sha256
           FROM bursts b
           LEFT JOIN LATERAL (
               SELECT *
               FROM successes s
               WHERE s.host = b.host
                 AND s.target_user = b.target_user
                 AND s.time >= b.burst_end_ms
                 AND s.time <= b.burst_end_ms + ?
               ORDER BY s.time ASC, s.event_id ASC
               LIMIT 1
           ) s ON TRUE
           QUALIFY ROW_NUMBER() OVER (
               PARTITION BY b.host, b.target_user, s.event_id
               ORDER BY b.fail_count DESC, b.burst_end_ms ASC
           ) = 1
           ORDER BY b.burst_start_ms, b.host, b.target_user""",
        [timespan_ms, min_failures, followup_ms],
    ).fetchall()

    findings = []
    for row in rows:
        (host, target_user, burst_start, burst_end, fail_count, fail_refs,
         s_id, s_sid, s_time, s_src_ip, s_off, s_len, s_ord, s_loc, s_sha) = row
        refs = list(fail_refs)
        if s_id is not None:
            refs.append(_ref_from_tuple(s_id, s_sid, s_off, s_len, s_ord, s_loc, s_sha, "successful_login"))
            summary = (
                f"{fail_count} failed logins for {target_user} on {host} followed by "
                f"successful login (src_ip={s_src_ip or 'unknown'})."
            )
            claim_key = "BRUTE_FORCE_THEN_SUCCESS"
            last_seen = s_time
        else:
            summary = f"{fail_count} failed logins for {target_user} on {host} within 5 minutes."
            claim_key = "BRUTE_FORCE_BURST"
            last_seen = burst_end
        findings.append(_make_finding(
            rule, "ACTIVE", burst_start, last_seen, claim_key, summary,
            {
                "host": host,
                "target_user": target_user,
                "fail_count": fail_count,
                "src_ip": s_src_ip,
                "followed_by_success": s_id is not None,
            },
            refs,
        ))
    return findings


def _run_suspicious_powershell_chain(db, rule):
    cfg = rule["correlation"]
    timespan_ms = cfg["timespan_ms"]
    basenames = cfg["basenames"]
    placeholders = ",".join("?" for _ in basenames)

    rows = db.execute(
        f"""WITH logins AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      json_extract_string(n.metadata, '$.target_user') AS principal,
                      json_extract_string(n.metadata, '$.session') AS session_id,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 3002 AND n.activity_id = 1 AND n.status_id = 1
                 AND n.time IS NOT NULL
                 AND json_extract_string(n.metadata, '$.target_user') IS NOT NULL
           ),
           procs AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.actor_user AS principal,
                      n.process_entity_id,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      json_extract_string(n.metadata, '$.session') AS session_id,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 1007 AND n.activity_id = 1
                 AND n.time IS NOT NULL
                 AND n.actor_user IS NOT NULL
                 AND json_extract_string(n.metadata, '$.process_basename') IN ({placeholders})
           )
           SELECT l.host, l.principal, l.time, p.time,
                  p.process_entity_id, p.process_basename,
                  l.event_id, l.source_file_id, l.byte_offset, l.byte_length, l.ordinal, l.locator_kind, l.sha256,
                  p.event_id, p.source_file_id, p.byte_offset, p.byte_length, p.ordinal, p.locator_kind, p.sha256
           FROM logins l
           JOIN procs p
             ON l.host = p.host
            AND l.principal = p.principal
            AND p.time >= l.time - ?
            AND p.time <= l.time + ?
           ORDER BY p.time, l.host, l.principal, p.event_id""",
        [*basenames, timespan_ms, timespan_ms],
    ).fetchall()

    findings = []
    for row in rows:
        (host, principal, l_time, p_time, proc_eid, basename,
         l_id, l_sid, l_off, l_len, l_ord, l_loc, l_sha,
         p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha) = row
        refs = [
            _ref_from_tuple(l_id, l_sid, l_off, l_len, l_ord, l_loc, l_sha, "login_event"),
            _ref_from_tuple(p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha, "interpreter_launch"),
        ]
        summary = (
            f"Successful login for {principal} on {host} correlated with "
            f"{basename} launch (process_entity_id={proc_eid}) within 10 minutes."
        )
        findings.append(_make_finding(
            rule, "ACTIVE", min(l_time, p_time), max(l_time, p_time),
            "LOGIN_INTERPRETER_CHAIN", summary,
            {
                "host": host,
                "principal": principal,
                "process_entity_id": proc_eid,
                "process_basename": basename,
                "delta_ms": p_time - l_time,
            },
            refs,
        ))
    return findings


def _run_process_file_modification(db, rule):
    timespan_ms = rule["correlation"]["timespan_ms"]
    pol = SUPPRESSION_POLICY["routine_editor_file"]

    rows = db.execute(
        """WITH procs AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.actor_user, n.process_entity_id, n.file_hash_sha256,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 1007 AND n.process_entity_id IS NOT NULL
           ),
           files AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id, n.file_hash_sha256,
                      json_extract_string(n.metadata, '$.path') AS path,
                      json_extract_string(n.metadata, '$.operation') AS operation,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 1001 AND n.process_entity_id IS NOT NULL
           ),
           staged_exec AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id, n.file_hash_sha256,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 1007 AND n.file_hash_sha256 IS NOT NULL
           )
           SELECT p.host, p.actor_user, p.process_entity_id, p.process_basename,
                  f.path, f.operation, f.file_hash_sha256, p.time, f.time,
                  p.event_id, p.source_file_id, p.byte_offset, p.byte_length, p.ordinal, p.locator_kind, p.sha256,
                  f.event_id, f.source_file_id, f.byte_offset, f.byte_length, f.ordinal, f.locator_kind, f.sha256,
                  e.event_id, e.source_file_id, e.time, e.process_entity_id, e.process_basename,
                  e.byte_offset, e.byte_length, e.ordinal, e.locator_kind, e.sha256
           FROM procs p
           JOIN files f
             ON p.host = f.host
            AND p.process_entity_id = f.process_entity_id
            AND p.time IS NOT NULL AND f.time IS NOT NULL
            AND f.time >= p.time
            AND f.time <= p.time + ?
           LEFT JOIN LATERAL (
               SELECT *
               FROM staged_exec e
               WHERE e.host = f.host
                 AND f.file_hash_sha256 IS NOT NULL
                 AND e.file_hash_sha256 = f.file_hash_sha256
                 AND e.time >= f.time
                 AND e.time <= f.time + ?
               ORDER BY e.time ASC, e.event_id ASC
               LIMIT 1
           ) e ON TRUE
           ORDER BY f.time, p.host, p.process_entity_id, f.event_id""",
        [timespan_ms, timespan_ms],
    ).fetchall()

    findings = []
    for row in rows:
        (host, actor_user, proc_eid, proc_base, f_path, f_op, f_hash, p_time, f_time,
         p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha,
         f_id, f_sid, f_off, f_len, f_ord, f_loc, f_sha,
         e_id, e_sid, e_time, e_proc_eid, e_base, e_off, e_len, e_ord, e_loc, e_sha) = row

        is_routine = (
            (proc_base or "").lower() in pol["process_basenames"]
            and (f_path or "").startswith(pol["path_prefix"])
            and (host or "").startswith(pol["host_prefix"])
            and (proc_eid or "").startswith(pol["entity_prefix"])
            and e_id is None
        )
        refs = [
            _ref_from_tuple(p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha, "writer_process"),
            _ref_from_tuple(f_id, f_sid, f_off, f_len, f_ord, f_loc, f_sha, "file_event"),
        ]
        last_seen = f_time
        if e_id is not None:
            refs.append(_ref_from_tuple(e_id, e_sid, e_off, e_len, e_ord, e_loc, e_sha, "staged_execution"))
            last_seen = e_time
            summary = (
                f"Process {proc_base} ({proc_eid}) wrote {f_path} (sha256={f_hash}) "
                f"on {host}, subsequently executed as {e_base} ({e_proc_eid})."
            )
            claim_key = "PROCESS_FILE_STAGED_EXECUTION"
        else:
            summary = (
                f"Process {proc_base} ({proc_eid}) performed {f_op or 'modification'} "
                f"on {f_path or 'unknown'} on {host}."
            )
            claim_key = "PROCESS_FILE_MODIFICATION"

        suppression = None
        disposition = "ACTIVE"
        if is_routine:
            disposition = "SUPPRESSED"
            suppression = {
                "policy_id": pol["policy_id"],
                "version": pol["version"],
                "reason": pol["reason"],
            }

        findings.append(_make_finding(
            rule, disposition, p_time, last_seen, claim_key, summary,
            {
                "host": host,
                "actor_user": actor_user,
                "process_entity_id": proc_eid,
                "process_basename": proc_base,
                "path": f_path,
                "operation": f_op,
                "file_hash_sha256": f_hash,
                "executed_process_entity_id": e_proc_eid,
            },
            refs,
            suppression=suppression,
        ))
    return findings


def _run_process_outbound_network(db, rule):
    timespan_ms = rule["correlation"]["timespan_ms"]
    pol = SUPPRESSION_POLICY["routine_intranet_egress"]

    rows = db.execute(
        """WITH procs AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.actor_user, n.process_entity_id,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 1007 AND n.process_entity_id IS NOT NULL
           ),
           flows AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id,
                      json_extract_string(n.metadata, '$.dst_ip') AS dst_ip,
                      json_extract_string(n.metadata, '$.dst_port') AS dst_port,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE n.class_uid = 4001 AND n.process_entity_id IS NOT NULL
           )
           SELECT p.host, p.actor_user, p.process_entity_id, p.process_basename,
                  f.dst_ip, f.dst_port, p.time, f.time,
                  p.event_id, p.source_file_id, p.byte_offset, p.byte_length, p.ordinal, p.locator_kind, p.sha256,
                  f.event_id, f.source_file_id, f.byte_offset, f.byte_length, f.ordinal, f.locator_kind, f.sha256
           FROM procs p
           JOIN flows f
             ON p.host = f.host
            AND p.process_entity_id = f.process_entity_id
            AND p.time IS NOT NULL AND f.time IS NOT NULL
            AND f.time >= p.time
            AND f.time <= p.time + ?
           ORDER BY f.time, p.host, p.process_entity_id, f.event_id""",
        [timespan_ms],
    ).fetchall()

    findings = []
    for row in rows:
        (host, actor_user, proc_eid, proc_base, dst_ip, dst_port, p_time, f_time,
         p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha,
         f_id, f_sid, f_off, f_len, f_ord, f_loc, f_sha) = row

        is_routine = (
            (proc_base or "").lower() in pol["process_basenames"]
            and dst_ip in pol["internal_dst_ips"]
            and (host or "").startswith(pol["host_prefix"])
            and (proc_eid or "").startswith(pol["entity_prefix"])
        )
        refs = [
            _ref_from_tuple(p_id, p_sid, p_off, p_len, p_ord, p_loc, p_sha, "source_process"),
            _ref_from_tuple(f_id, f_sid, f_off, f_len, f_ord, f_loc, f_sha, "network_connection"),
        ]
        summary = (
            f"Process {proc_base} ({proc_eid}) initiated outbound connection to "
            f"{dst_ip or 'unknown'}:{dst_port or 'unknown'} on {host}."
        )
        suppression = None
        disposition = "ACTIVE"
        if is_routine:
            disposition = "SUPPRESSED"
            suppression = {
                "policy_id": pol["policy_id"],
                "version": pol["version"],
                "reason": pol["reason"],
            }
        findings.append(_make_finding(
            rule, disposition, p_time, f_time, "PROCESS_OUTBOUND_NETWORK", summary,
            {
                "host": host,
                "actor_user": actor_user,
                "process_entity_id": proc_eid,
                "process_basename": proc_base,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
            },
            refs,
            suppression=suppression,
        ))
    return findings


def _run_benign_service_restart(db, rule):
    timespan_ms = rule["correlation"]["timespan_ms"]
    pol = SUPPRESSION_POLICY["benign_service_restart"]

    rows = db.execute(
        """WITH stops AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE json_extract_string(n.metadata, '$.EventID') = '1100'
                 AND n.time IS NOT NULL
           ),
           starts AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256
               FROM normalized_events n
               JOIN raw_events r USING (event_id, source_file_id)
               WHERE json_extract_string(n.metadata, '$.EventID') = '4608'
                 AND n.time IS NOT NULL
           )
           SELECT s.host, s.time, st.time,
                  s.event_id, s.source_file_id, s.byte_offset, s.byte_length, s.ordinal, s.locator_kind, s.sha256,
                  st.event_id, st.source_file_id, st.byte_offset, st.byte_length, st.ordinal, st.locator_kind, st.sha256
           FROM stops s
           JOIN LATERAL (
               SELECT *
               FROM starts st
               WHERE st.host = s.host
                 AND st.time >= s.time
                 AND st.time <= s.time + ?
               ORDER BY st.time ASC, st.event_id ASC
               LIMIT 1
           ) st ON TRUE
           ORDER BY s.time, s.host, s.event_id""",
        [timespan_ms],
    ).fetchall()

    findings = []
    for row in rows:
        (host, s_time, st_time,
         s_id, s_sid, s_off, s_len, s_ord, s_loc, s_sha,
         st_id, st_sid, st_off, st_len, st_ord, st_loc, st_sha) = row
        refs = [
            _ref_from_tuple(s_id, s_sid, s_off, s_len, s_ord, s_loc, s_sha, "service_stop"),
            _ref_from_tuple(st_id, st_sid, st_off, st_len, st_ord, st_loc, st_sha, "service_start"),
        ]
        summary = (
            f"Benign Eventlog restart on {host}: EventID 1100 followed by 4608 "
            f"after {(st_time - s_time) // 1000}s."
        )
        findings.append(_make_finding(
            rule, "SUPPRESSED", s_time, st_time, "BENIGN_SERVICE_RESTART", summary,
            {"host": host, "restart_delta_ms": st_time - s_time},
            refs,
            suppression={
                "policy_id": pol["policy_id"],
                "version": pol["version"],
                "reason": pol["reason"],
            },
        ))
    return findings


RULE_RUNNERS = {
    "brute_force_then_success": _run_brute_force_then_success,
    "suspicious_powershell_chain": _run_suspicious_powershell_chain,
    "process_file_modification": _run_process_file_modification,
    "process_outbound_network": _run_process_outbound_network,
    "benign_service_restart": _run_benign_service_restart,
}


def run_correlations(db, *, include_suppressed=True, rule_id=None, disposition=None):
    """Execute Sigma v2-style correlation rules via parameterized DuckDB SQL.

    Returns structured findings where every claim includes exact `event_id` and
    SHA-256 hash citations. Raw events in Parquet/SQLite are never modified.
    """
    all_findings = []
    seen = set()

    for rule in SIGMA_CORRELATION_RULES:
        if rule_id is not None and rule["id"] != rule_id:
            continue
        runner = RULE_RUNNERS[rule["id"]]
        for finding in runner(db, rule):
            if finding["finding_id"] in seen:
                continue
            seen.add(finding["finding_id"])
            all_findings.append(finding)

    # Deterministic ordering: ACTIVE first, then severity, then timestamp, rule, id.
    all_findings.sort(key=lambda f: (
        f["disposition"] != "ACTIVE",
        SEVERITY_RANK.get(f["level"], 9),
        f["first_seen_ms"] is None,
        f["first_seen_ms"] or 0,
        f["rule_id"],
        f["finding_id"],
    ))

    active_count = sum(1 for f in all_findings if f["disposition"] == "ACTIVE")
    suppressed_count = sum(1 for f in all_findings if f["disposition"] == "SUPPRESSED")
    by_rule_active = {}
    by_rule_suppressed = {}
    for f in all_findings:
        bucket = by_rule_active if f["disposition"] == "ACTIVE" else by_rule_suppressed
        bucket[f["rule_id"]] = bucket.get(f["rule_id"], 0) + 1

    filtered = all_findings
    if not include_suppressed:
        filtered = [f for f in filtered if f["disposition"] != "SUPPRESSED"]
    if disposition is not None:
        filtered = [f for f in filtered if f["disposition"] == disposition]

    return {
        "findings": filtered,
        "summary": {
            "total": len(all_findings),
            "returned": len(filtered),
            "active_count": active_count,
            "suppressed_count": suppressed_count,
            "by_rule_active": dict(sorted(by_rule_active.items())),
            "by_rule_suppressed": dict(sorted(by_rule_suppressed.items())),
        },
        "rules_evaluated": [
            r["id"] for r in SIGMA_CORRELATION_RULES
            if rule_id is None or r["id"] == rule_id
        ],
    }
