"""Deterministic PS2 correlations using DuckDB projections and rolling Python windows."""
from collections import Counter, deque
from ipaddress import ip_address
from itertools import groupby
from uuid import UUID, uuid5

from . import context, triage
from .profile import PROFILE, PROFILE_HASH
from .restarts import RESTARTS, SERVICE_RESTART_WINDOW_MS

FINDING_NAMESPACE = UUID("8b7d4e21-3c9f-4a62-9e55-1f0d2b8a4c73")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

# Modular Sigma v2-style correlation rule specifications.
SIGMA_CORRELATION_RULES = [
    {
        "id": "failed_logins_across_accounts",
        "title": "Possible password spray across accounts",
        "level": PROFILE["account_spray"]["level"], "mitre": ["T1110.003"],
        "correlation": PROFILE["account_spray"],
    },
    {
        "id": "brute_force_then_success",
        "title": "Repeated failed logins",
        "level": PROFILE["burst_then_success"]["level"],
        "mitre": ["T1110", "T1110.001"],
        "correlation": {
            **PROFILE["burst_then_success"],
            "timespan_ms": PROFILE["failed_burst"]["timespan_ms"],
            "followup_ms": PROFILE["burst_then_success"]["timespan_ms"],
            "min_failures": PROFILE["failed_burst"]["condition"]["gte"],
        },
    },
    {
        "id": "suspicious_powershell_chain",
        "title": "Login and script interpreter activity",
        "level": PROFILE["login_shell"]["level"],
        "mitre": ["T1059"],
        "correlation": {**PROFILE["login_shell"], "basenames": triage.INTERPRETERS},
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
            "timespan_ms": SERVICE_RESTART_WINDOW_MS,
        },
    },
]

# Post-detection suppression policies. Applied ONLY after SQL detection;
# raw events in Parquet/SQLite are never modified or dropped.
SUPPRESSION_POLICY = {
    "routine_editor_file": {
        "policy_id": "POL-ROUTINE-EDITOR-FILE-001",
        "version": "1",
        "reason": "Pinned demo files confirm routine editor.exe activity in notes/.",
        "process_basenames": ("editor.exe",),
        "path_prefix": "notes/",
        "host_prefix": "desk-",
        "entity_prefix": "routine-",
    },
    "routine_intranet_egress": {
        "policy_id": "POL-ROUTINE-NET-001",
        "version": "1",
        "reason": "Pinned demo files confirm routine editor.exe traffic to 192.0.2.20:443.",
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
    if not refs:
        raise ValueError("missing evidence")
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
        "parameters": {**parameters, "profile_sha256": PROFILE_HASH},
        "suppression": suppression,
        "evidence_refs": refs,
    }


def _login_rows(db, spray=False):
    # One sorted projection. Grouping and order expressions are fixed constants.
    rows = db.execute("""
        WITH logins AS (
            SELECT host, time, status_id, metadata->>'target_user' AS target,
                   coalesce(nullif(metadata->>'src_ip',''), nullif(metadata->>'IpAddress',''),
                            nullif(metadata->>'SourceIp',''), nullif(metadata->>'addr','')) AS src,
                   in_scope, uncertainty, event_id, source_file_id, byte_offset, byte_length, ordinal, locator_kind, sha256
            FROM rule_inputs WHERE class_uid=3002 AND activity_id=1 AND IF(?,status_id=2,in_scope)
        )
        SELECT * FROM logins WHERE target IS NOT NULL AND (NOT ? OR src IS NOT NULL)
        ORDER BY host, IF(?,src,target), time, status_id, event_id
    """, [spray, spray, spray])
    while batch := rows.fetchmany(2048):
        for host, time, status, target, src, scoped, uncertainty, *locator in batch:
            ref = _ref_from_tuple(*locator, "successful_login" if status == 1 else "failed_login")
            yield host, time, status, target, src, scoped, ref, uncertainty


def _run_password_spray(db, rule):
    """Sigma value_count. Expiry removes a target only after its last witness."""
    cfg = rule["correlation"]
    threshold = cfg["condition"]["gte"]
    for (host, src), rows in groupby(_login_rows(db, spray=True), lambda r: (r[0], r[4])):
        try:
            address = ip_address(src)
        except ValueError:
            continue
        if address.is_unspecified or address.is_loopback:
            continue
        window, counts = deque(), Counter()
        for t, simultaneous in groupby(rows, lambda row: row[1]):
            while window and window[0][1] < t - cfg["timespan_ms"]:
                old = window.popleft()[3]
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
            below = len(counts) < threshold
            for row in simultaneous:
                window.append(row)
                counts[row[3]] += 1
            if below and len(counts) >= threshold and any(row[5] for row in window):
                yield _make_finding(
                    rule, "ACTIVE", window[0][1], t, "MULTI_ACCOUNT_FAILURES",
                    f"Failed logins from {src} targeted {len(counts)} accounts on {host} within {cfg['timespan']}.",
                    {"host": host, "src_ip": src, "distinct_accounts": len(counts),
                     "fail_count": len(window)}, [row[6] for row in window])


def _run_brute_force_then_success(db, rule):
    """Inclusive event_count followed by an optional strictly later success.

    A deque avoids the quadratic join of every failure against its predecessors.
    At equal timestamps successes are processed first, so ties cannot prove order.
    """
    cfg = rule["correlation"]
    window_ms = cfg["timespan_ms"]
    for (host, target), rows in groupby(_login_rows(db), lambda r: (r[0], r[3])):
        window = deque()
        pending = None

        def finding(success=None):
            start, end, failures, _ = pending
            count = len(failures)
            src = success[4] if success else None
            refs = failures.copy()
            if success:
                refs.append(success[6])
                summary = (f"{count} failed logins for {target} on {host} followed by "
                           f"successful login (src_ip={src or 'unknown'}).")
            else:
                summary = f"{count} failed logins for {target} on {host} within {PROFILE['failed_burst']['timespan']}."
            return _make_finding(
                rule if success else {**rule, "level": PROFILE["failed_burst"]["level"]},
                "ACTIVE", start, success[1] if success else end,
                "BRUTE_FORCE_THEN_SUCCESS" if success else "BRUTE_FORCE_BURST", summary,
                {"host": host, "target_user": target, "fail_count": count,
                 "src_ip": src, "followed_by_success": success is not None}, refs)

        for row in rows:
            t = row[1]
            if pending and t > pending[1] + cfg["followup_ms"]:
                yield finding()
                pending = None
                window.clear()
            if row[2] == 1:
                if pending and t - row[7] > pending[3] and t + row[7] - pending[1] <= cfg["followup_ms"]:
                    yield finding(row)
                    pending = None
                    window.clear()
                continue
            while window and window[0][1] < t - window_ms:
                window.popleft()
            if pending and len(window) < cfg["min_failures"]:
                yield finding()
                pending = None
            window.append(row)
            if not pending and len(window) >= cfg["min_failures"]:
                pending = (window[0][1], t, [item[6] for item in window],
                           max(item[1] + item[7] for item in window))
        if pending:
            yield finding()


def _run_suspicious_powershell_chain(db, rule):
    cfg = rule["correlation"]
    timespan_ms = cfg["timespan_ms"]
    basenames = cfg["basenames"]

    rows = db.execute(
        """WITH logins AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      json_extract_string(n.metadata, '$.target_user') AS principal,
                      json_extract_string(n.metadata, '$.session') AS session_id, n.boot, n.uncertainty,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.in_scope AND n.class_uid = 3002 AND n.activity_id = 1 AND n.status_id = 1
                 AND n.time IS NOT NULL
                 AND json_extract_string(n.metadata, '$.target_user') IS NOT NULL
           ),
           procs AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.actor_user AS principal,
                      n.process_entity_id,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      json_extract_string(n.metadata, '$.session') AS session_id, n.boot, n.uncertainty,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.in_scope AND n.class_uid = 1007 AND n.activity_id = 1
                 AND n.time IS NOT NULL
                 AND n.actor_user IS NOT NULL
                 AND json_extract_string(n.metadata, '$.process_basename') = ANY(?)
           )
           SELECT l.host, l.principal, l.time, p.time,
                  p.process_entity_id, p.process_basename,
                  l.event_id, l.source_file_id, l.byte_offset, l.byte_length, l.ordinal, l.locator_kind, l.sha256,
                  p.event_id, p.source_file_id, p.byte_offset, p.byte_length, p.ordinal, p.locator_kind, p.sha256
           FROM logins l
           JOIN procs p
             ON l.host = p.host
            AND l.principal = p.principal
            AND (l.session_id IS NULL OR p.session_id IS NULL OR l.session_id=p.session_id)
            AND (l.boot IS NULL OR p.boot IS NULL OR l.boot=p.boot)
            AND abs(p.time - l.time) + l.uncertainty + p.uncertainty <= ?
           QUALIFY row_number() OVER (PARTITION BY p.event_id ORDER BY abs(l.time-p.time), l.event_id)=1
           ORDER BY p.time, l.host, l.principal, p.event_id""",
        [basenames, timespan_ms],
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
            f"{basename} launch (process_entity_id={proc_eid}) within {cfg['timespan']}."
        )
        findings.append(_make_finding(
            {**rule, "mitre": ["T1059", "T1059.001"]} if basename in ("powershell.exe", "pwsh.exe") else rule,
            "ACTIVE", min(l_time, p_time), max(l_time, p_time),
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
                      n.actor_user, n.process_entity_id, n.next_start, n.boot, n.uncertainty, n.file_hash_sha256,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.in_scope AND n.class_uid = 1007 AND n.process_entity_id IS NOT NULL
           ),
           files AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id, n.file_hash_sha256, n.boot, n.uncertainty,
                      coalesce(nullif(n.metadata->>'path', ''), nullif(n.metadata->>'TargetFilename', '')) AS path,
                      json_extract_string(n.metadata, '$.operation') AS operation,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.class_uid = 1001 AND n.process_entity_id IS NOT NULL
                 AND n.activity_id NOT IN (2, 4)
                 AND lower(coalesce(n.metadata->>'operation','')) NOT IN ('read','delete')
           ),
           staged_exec AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id, n.file_hash_sha256, n.boot, n.uncertainty,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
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
            AND (p.next_start IS NULL OR f.time < p.next_start)
            AND (p.boot IS NULL OR f.boot IS NULL OR p.boot=f.boot)
            AND f.time - p.time > p.uncertainty + f.uncertainty
            AND f.time - p.time + p.uncertainty + f.uncertainty <= ?
           LEFT JOIN LATERAL (
               SELECT *
               FROM staged_exec e
               WHERE e.host = f.host
                 AND f.file_hash_sha256 IS NOT NULL
                 AND e.file_hash_sha256 = f.file_hash_sha256
                 AND (e.boot IS NULL OR f.boot IS NULL OR e.boot=f.boot)
                 AND e.time - f.time > e.uncertainty + f.uncertainty
                 AND e.time - f.time + e.uncertainty + f.uncertainty <= ?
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
                      n.actor_user, n.process_entity_id, n.next_start, n.boot, n.uncertainty,
                      json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.in_scope AND n.class_uid = 1007 AND n.process_entity_id IS NOT NULL
           ),
           flows AS (
               SELECT n.event_id, n.source_file_id, n.host, n.time,
                      n.process_entity_id, n.boot, n.uncertainty,
                      coalesce(nullif(n.metadata->>'dst_ip', ''), nullif(n.metadata->>'DestinationIp', '')) AS dst_ip,
                      coalesce(nullif(n.metadata->>'dst_port', ''), nullif(n.metadata->>'DestinationPort', '')) AS dst_port,
                      n.byte_offset, n.byte_length, n.ordinal, n.locator_kind, n.sha256
               FROM rule_inputs n
               WHERE n.class_uid = 4001 AND n.process_entity_id IS NOT NULL
                 AND lower(coalesce(n.metadata->>'direction','')) NOT IN ('inbound','in','ingress')
                 AND lower(coalesce(n.metadata->>'Initiated','')) NOT IN ('false','0')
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
            AND (p.next_start IS NULL OR f.time < p.next_start)
            AND (p.boot IS NULL OR f.boot IS NULL OR p.boot=f.boot)
            AND f.time - p.time > p.uncertainty + f.uncertainty
            AND f.time - p.time + p.uncertainty + f.uncertainty <= ?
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
            and dst_ip in pol["internal_dst_ips"] and dst_port == "443"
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
        RESTARTS + """
           SELECT s.host, s.time, st.time,
                  s.event_id, s.source_file_id, s.byte_offset, s.byte_length, s.ordinal, s.locator_kind, s.sha256,
                  st.event_id, st.source_file_id, st.byte_offset, st.byte_length, st.ordinal, st.locator_kind, st.sha256
           FROM pairs p
           JOIN rule_inputs s ON s.event_id=p.event_id
           JOIN rule_inputs st ON st.event_id=p.start_id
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
    "failed_logins_across_accounts": _run_password_spray,
    "brute_force_then_success": _run_brute_force_then_success,
    "suspicious_powershell_chain": _run_suspicious_powershell_chain,
    "process_file_modification": _run_process_file_modification,
    "process_outbound_network": _run_process_outbound_network,
    "benign_service_restart": _run_benign_service_restart,
}


def run_correlations(db, *, include_suppressed=True, rule_id=None, disposition=None,
                     attack_type=None, account=None, host=None):
    """Execute Sigma v2-style correlation rules via parameterized DuckDB SQL.

    Returns structured findings where every claim includes exact `event_id` and
    SHA-256 hash citations. Raw events in Parquet/SQLite are never modified.
    """
    all_findings = []
    seen = set()

    selected = [
        rule for rule in SIGMA_CORRELATION_RULES
        if (rule_id is None or rule["id"] == rule_id)
        and (attack_type is None or rule["id"] == triage.RULES[attack_type])
        and (account is None or rule["id"] != "benign_service_restart")
    ]
    rule_ids = [rule["id"] for rule in selected]
    if selected:
        triage.prepare(db, rule_ids, account=account, host=host)
    for rule in selected:
        runner = RULE_RUNNERS[rule["id"]]
        for finding in runner(db, rule):
            if finding["finding_id"] in seen:
                continue
            seen.add(finding["finding_id"])
            all_findings.append(finding)

    if all_findings:
        context.apply(db, all_findings)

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

    result = {
        "findings": filtered,
        "summary": {
            "total": len(all_findings),
            "returned": len(filtered),
            "active_count": active_count,
            "suppressed_count": suppressed_count,
            "by_rule_active": dict(sorted(by_rule_active.items())),
            "by_rule_suppressed": dict(sorted(by_rule_suppressed.items())),
        },
        "rules_evaluated": rule_ids,
    }
    if attack_type is not None or account is not None or host is not None:
        candidates = db.execute("SELECT count(*) FROM rule_inputs").fetchone()[0] if selected else 0
        result["scope"] = dict(attack_type=attack_type, account=account, host=host,
                               candidate_events=candidates)
    return result
