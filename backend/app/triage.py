"""Classify observations before correlation. No persistent changes to evidence."""
from typing import Literal

from .profile import PROFILE

AttackType = Literal["credential_access", "password_spray", "script_execution", "file_activity",
                     "network_activity", "service_restart"]
Behavior = Literal["failed_login", "successful_login", "other_login", "interpreter_start",
                   "process_start", "file_write", "file_read", "file_delete", "other_file",
                   "inbound_connection", "outbound_connection", "other_connection",
                   "service_stop", "service_start", "audit_change", "clock_change", "other"]

# A category selects a detector, never a verdict about a person.
RULES = {
    "credential_access": "brute_force_then_success",
    "password_spray": "failed_logins_across_accounts",
    "script_execution": "suspicious_powershell_chain",
    "file_activity": "process_file_modification",
    "network_activity": "process_outbound_network",
    "service_restart": "benign_service_restart",
}

# One primary behavior per record. Keep unknowns visible. An authentication
# target can be a victim, and is distinct from a process or file actor.
INTERPRETERS = PROFILE["interpreter_start"]["process_basename"]
CLASSIFY = """
    CREATE OR REPLACE TEMP VIEW classified AS
    WITH fields AS (
        SELECT n.*, coalesce(metadata->>'EventID', metadata->>'event_code') AS win_code,
            CASE WHEN class_uid=3002 THEN nullif(metadata->>'target_user','') END AS login_target,
            lower(coalesce(metadata->>'operation','')) AS operation_name,
            lower(coalesce(metadata->>'direction','')) AS direction_name,
            lower(coalesce(metadata->>'Initiated','')) AS initiated
        FROM normalized_events n
    )
    SELECT *,
        coalesce(login_target,actor_user) AS subject,
        CASE WHEN login_target IS NOT NULL THEN 'target'
             WHEN actor_user IS NOT NULL THEN 'actor' ELSE 'unattributed' END AS subject_role,
        CASE class_uid WHEN 3002 THEN 'login' WHEN 1007 THEN 'process'
             WHEN 1001 THEN 'file' WHEN 4001 THEN 'network' ELSE 'system_or_other' END AS domain,
        CASE
            WHEN class_uid=3002 THEN CASE status_id
                WHEN 2 THEN 'failed_login' WHEN 1 THEN 'successful_login' ELSE 'other_login' END
            WHEN class_uid=1007 THEN CASE
                WHEN list_contains(getvariable('ct_interpreters'),metadata->>'process_basename')
                THEN 'interpreter_start' ELSE 'process_start' END
            WHEN class_uid=1001 THEN CASE
                WHEN activity_id=2 OR operation_name='read' THEN 'file_read'
                WHEN activity_id=4 OR operation_name='delete' THEN 'file_delete'
                WHEN activity_id IN (1,3) OR operation_name IN ('write','create','update','modify')
                THEN 'file_write' ELSE 'other_file' END
            WHEN class_uid=4001 THEN CASE
                WHEN direction_name IN ('inbound','in','ingress') OR initiated IN ('false','0')
                THEN 'inbound_connection'
                WHEN direction_name IN ('outbound','out','egress') OR initiated IN ('true','1')
                THEN 'outbound_connection' ELSE 'other_connection' END
            WHEN (metadata->>'clock_change') IS NOT NULL THEN 'clock_change'
            WHEN win_code='1100' THEN 'service_stop'
            WHEN win_code='4608' THEN 'service_start'
            WHEN win_code IN ('1102','104','4719','1101','1104','1108','4612')
                OR coalesce(metadata->>'audit_type',metadata->>'type')='CONFIG_CHANGE' THEN 'audit_change'
            ELSE 'other'
        END AS behavior
    FROM fields
"""


def classify(db):
    db.execute("SET VARIABLE ct_interpreters = ?", [INTERPRETERS])
    db.execute(CLASSIFY)


def overview(db, *, host=None, account=None, behavior=None, limit=50, offset=0):
    """One grouped scan. No rules, provenance joins, graphs or report generation."""
    classify(db)
    filters, args = [], []
    for column, value in (("host", host), ("subject", account), ("behavior", behavior)):
        if value is not None:
            filters.append(column + " = ?")
            args.append(value)
    where = " AND ".join(filters) or "TRUE"
    db.execute("""
        CREATE OR REPLACE TEMP TABLE activity_counts AS
        SELECT subject, subject_role, domain, behavior, count(*) AS records,
               min(time) AS first_ms, max(time) AS last_ms, count(*)-count(time) AS undated
        FROM classified WHERE """ + where + " GROUP BY 1,2,3,4", args)
    total, undated, unknown, accounts = db.execute("""
        SELECT coalesce(sum(records),0), coalesce(sum(undated),0),
               coalesce(sum(records) FILTER(WHERE subject IS NULL),0),
               count(DISTINCT subject)
        FROM activity_counts
    """).fetchone()
    domains, behaviors = {}, {}
    for domain, name, n in db.execute("""
        SELECT domain,behavior,sum(records) FROM activity_counts GROUP BY 1,2 ORDER BY 1,2
    """).fetchall():
        domains[domain] = domains.get(domain, 0) + n
        behaviors[name] = behaviors.get(name, 0) + n
    rows = db.execute("""
        WITH selected AS (
            SELECT subject,sum(records) AS total FROM activity_counts WHERE subject IS NOT NULL
            GROUP BY subject ORDER BY total DESC,subject LIMIT ? OFFSET ?
        )
        SELECT subject,total,subject_role,behavior,sum(records),min(first_ms),max(last_ms)
        FROM activity_counts JOIN selected USING(subject)
        GROUP BY 1,2,3,4 ORDER BY total DESC,subject,subject_role,behavior
    """, [limit, offset]).fetchall()
    profiles = {}
    for subject, n, role, name, observed, first, last in rows:
        profile = profiles.setdefault(subject, {"account": subject, "records": n, "activity": []})
        profile["activity"].append({"role": role, "behavior": name, "records": observed,
                                    "first_ms": first, "last_ms": last})
    return dict(total=total, undated=undated, unattributed=unknown, by_domain=domains,
                by_behavior=behaviors, account_count=accounts, accounts=list(profiles.values()),
                attack_types=RULES)


# These expressions are fixed application code. Only bound values come from a request.
# Independent branches preserve overlapping evidence, e.g. a login followed by an
# interpreter can also belong to a credential-access finding.
_INPUTS = {
    "password_spray": "(class_uid=3002 AND status_id=2 AND login_target IS NOT NULL)",
    "credential_access": "(class_uid=3002 AND status_id IN (1,2) AND login_target IS NOT NULL)",
    "script_execution": """((class_uid=3002 AND status_id=1 AND login_target IS NOT NULL)
                           OR (class_uid=1007 AND behavior='interpreter_start'))""",
    "file_activity": """((class_uid=1007 AND (process_entity_id IS NOT NULL OR file_hash_sha256 IS NOT NULL))
                        OR (class_uid=1001 AND process_entity_id IS NOT NULL
                            AND behavior IN ('file_write','other_file')))""",
    "network_activity": """(process_entity_id IS NOT NULL AND (class_uid=1007 OR
                           (class_uid=4001 AND behavior<>'inbound_connection')))""",
    "service_restart": "win_code IN ('1100','4608')",
}


def prepare(db, rule_ids, *, account=None, host=None):
    """Materialize only selected rule inputs, including linked process evidence."""
    classify(db)
    selected = [key for key, rule in RULES.items() if rule in rule_ids]
    where = ["time IS NOT NULL", "host IS NOT NULL", "original",
             "coalesce(metadata->>'time_conflict','false') <> 'true'",
             "(" + " OR ".join(_INPUTS[key] for key in selected) + ")"]
    args = []
    if host is not None:
        where.append("host=?")
        args.append(host)
    # When scoped, only the initiating principal must match. A file writer,
    # subsequent execution and network flow may be logged under different users.
    scope, related, keep = "TRUE", "", ""
    if account is not None and not {"file_activity", "network_activity", "password_spray"}.intersection(selected):
        where.append("subject=?")
        args.append(account)
    elif account is not None:
        scope = "coalesce(subject = ?, false)"
        args.insert(0, account)
        related = """
            , linked AS (
                SELECT f.event_id, f.host, f.class_uid, f.file_hash_sha256
                FROM candidates f SEMI JOIN candidates p
                  ON p.in_scope AND p.class_uid=1007 AND p.host=f.host
                 AND p.process_entity_id=f.process_entity_id
                WHERE f.class_uid IN (1001,4001)
            )
        """
        keep = """WHERE (c.in_scope AND c.class_uid IN (3002,1007))
                       OR c.event_id IN (SELECT event_id FROM linked)"""
        if "file_activity" in selected:
            keep += """ OR (c.class_uid=1007 AND (c.host,c.file_hash_sha256) IN
                         (SELECT host,file_hash_sha256 FROM linked
                          WHERE class_uid=1001 AND file_hash_sha256 IS NOT NULL))"""
        if "password_spray" in selected:
            keep += " OR (c.class_uid=3002 AND c.status_id=2)"
    db.execute("""
        CREATE OR REPLACE TEMP TABLE rule_inputs AS
        WITH starts AS (
            SELECT event_id, lead(time) OVER life AS next_start,
                   count(*) OVER (PARTITION BY host,process_entity_id,time) AS concurrent_starts
            FROM detection_events
            WHERE class_uid=1007 AND process_entity_id IS NOT NULL AND time IS NOT NULL
            WINDOW life AS (PARTITION BY host,process_entity_id ORDER BY time,event_id)
        ), jumps AS (
            SELECT host, time, abs(try_cast(metadata->>'clock_jump_ms' AS BIGINT)) AS span_ms
            FROM detection_events WHERE (metadata->>'clock_change') IS NOT NULL
        ), candidates AS (
            SELECT event_id, source_file_id, class_uid, activity_id, status_id, time, host,
                   actor_user, process_entity_id, file_hash_sha256, metadata,
                   metadata->>'boot_id' AS boot, next_start,
                   """ + scope + """ AS in_scope
            FROM classified JOIN source_context USING(source_file_id) LEFT JOIN starts USING(event_id)
            WHERE coalesce(concurrent_starts,1)=1 AND """ + " AND ".join(where) + """
        ) """ + related + """
        SELECT c.*, r.byte_offset, r.byte_length, r.ordinal, r.locator_kind, r.sha256,
               coalesce((SELECT max(coalesce(j.span_ms,86400001)) FROM jumps j
                         WHERE j.host=c.host AND (j.span_ms IS NULL OR j.time IS NULL
                               OR abs(c.time-j.time)<=j.span_ms)),0) AS uncertainty
        FROM candidates c JOIN raw_events r USING(event_id, source_file_id)
    """ + keep, args)
