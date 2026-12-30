"""Operator-controlled context. Evidence fields cannot authorize suppression."""
import json
import os

from pydantic import BaseModel, ConfigDict, Field

from .boundary import unique_keys

# Byte hashes of the generator's unmodified, inert files. A lookalike editor,
# path, machine or entity name alone never authorizes a demo suppression.
DEMO_PROCESS = "96f167e611f6949599ea23747b50c50e514c41c49072d9f692666987299eb0d9"
DEMO_FILES = "023b82824eb2d9146f6a516c4773334007487d5115a4298f9ba0b84b98488433"
DEMO_NETWORK = "c763883ffd2e8b811268e8fd9bbfaca6c991ecea94e00bee9b1c69e21ebfa1cb"


class Approval(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True, str_min_length=1)
    ticket: str = Field(max_length=96, pattern=r"^[A-Za-z0-9_.-]+$")
    account: str
    host: str
    tool_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    dst_ip: str
    dst_port: int = Field(ge=1, le=65535)
    start_ms: int
    expires_ms: int


def approvals():
    # Local server configuration only. Invalid policy never hides a finding.
    raw = os.environ.get("CYBERTRACE_ADMIN_APPROVALS")
    if not raw:
        return []
    try:
        items = json.loads(raw, object_pairs_hook=unique_keys)
        if not isinstance(items, list) or len(items) > 100:
            return []
        rules = [Approval.model_validate(item) for item in items]
        if len({rule.ticket for rule in rules}) != len(rules):
            return []
        return rules
    except (ValueError, RecursionError):
        return []


def apply(db, findings):
    digests = dict(db.execute("SELECT source_file_id, digest FROM source_context").fetchall())
    rules = approvals()
    tools = {}
    if rules:
        tools = {eid: (sha, user, direction) for eid, sha, user, direction in db.execute("""
            SELECT event_id, file_hash_sha256, actor_user,
                   CASE WHEN lower(metadata->>'direction') IN ('outbound','out','egress')
                          OR lower(metadata->>'Initiated') IN ('true','1') THEN true ELSE false END
            FROM rule_inputs WHERE class_uid IN (1007,4001)
        """).fetchall()}
    for f in findings:
        network = f["rule_id"] == "process_outbound_network"
        if not network and f["rule_id"] != "process_file_modification":
            continue
        first, second = f["evidence_refs"][:2]
        if f["disposition"] == "SUPPRESSED":
            if (digests[first["source_file_id"]] == DEMO_PROCESS and
                    digests[second["source_file_id"]] == (DEMO_NETWORK if network else DEMO_FILES)):
                continue
            f.update(disposition="ACTIVE", suppression=None)
        if not network or not rules:
            continue
        params = f["parameters"]
        tool_hash, user, _ = tools[first["event_id"]]
        _, flow_user, outbound = tools[second["event_id"]]
        for rule in rules:
            if (outbound and tool_hash == rule.tool_sha256 and user == flow_user == rule.account
                    and params["host"] == rule.host and params["dst_ip"] == rule.dst_ip
                    and str(params["dst_port"]) == str(rule.dst_port)
                    and rule.start_ms <= f["first_seen_ms"] < f["last_seen_ms"] < rule.expires_ms):
                f.update(disposition="SUPPRESSED", suppression={
                    "policy_id": rule.ticket, "version": "1",
                    "reason": "Approved outbound tool, operator, host, destination and time interval.",
                })
                break
