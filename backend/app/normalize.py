"""Lean event projection. Never infer missing dates or use the workstation zone."""
import json
import re
from datetime import datetime, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CLASSES = {"auth": 3002, "login": 3002, "process": 1007, "file": 1001, "network": 4001}
AUDIT = {"EXECVE": 1007, "PATH": 1001, "USER_LOGIN": 3002, "USER_AUTH": 3002,
         "SOCKADDR": 4001}


def instant(value, zone=None):
    raw = str(value) if value is not None else ""
    try:
        if re.fullmatch(r"\d{9,10}(\.\d+)?|\d{13}", raw):
            return int(Decimal(raw) * (1 if len(raw) == 13 and "." not in raw else 1000)), "UTC"
        if not re.search(r"[T ]\d\d:\d\d", raw):
            return None, zone
        dt = datetime.fromisoformat(raw.removesuffix(" UTC"))
        if dt.tzinfo is not None:
            suffix = re.search(r"(?:Z|[+-]\d\d:?\d\d)$", raw.removesuffix(" UTC"))
            zone = suffix[0] if suffix else dt.strftime("%z")
        elif zone:
            if zone in ("Z", "UTC"):
                tz = timezone.utc
            elif re.fullmatch(r"[+-]\d\d:?\d\d", zone):
                tz = datetime.fromisoformat("2000-01-01T00:00" + zone).tzinfo
            else:
                tz = ZoneInfo(zone)
            dt = dt.replace(tzinfo=tz)
            if dt.utcoffset() != dt.replace(fold=1).utcoffset():
                return None, zone  # DST fold or skipped time
        else:
            return None, None
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        delta = dt.astimezone(timezone.utc) - epoch
        return delta.days * 86400000 + delta.seconds * 1000 + delta.microseconds // 1000, zone
    except (ValueError, OverflowError, ZoneInfoNotFoundError, OSError, TypeError):
        return None, zone


def normalize(record, event_id, source_id, zone, host_hint):
    fields = record.fields

    def get(*names):
        for name in names:
            val = fields.get(name)
            if isinstance(val, (str, int, float)) and val != "":
                return str(val)
        return None

    raw = get("timestamp", "time", "@timestamp", "ts", "TimeCreated", "UtcTime")
    stamp, tz = instant(raw, get("source_tz") or zone)
    code = get("EventID", "event_code", "event_id")
    provider = (get("provider", "Provider") or "").lower()
    domain = (get("domain", "event_type", "type") or "").lower()
    cls = CLASSES.get(domain, AUDIT.get(get("audit_type"), 0))
    if code in ("4624", "4625"):
        cls = 3002
    elif code == "4688":
        cls = 1007
    elif "sysmon" in provider:
        cls = {"1": 1007, "3": 4001, "11": 1001}.get(code, cls)
    if get("program") == "sshd":
        cls = 3002
    activity = {3002: 1, 1007: 1, 1001: 1, 4001: 1}.get(cls, 0)
    if cls == 1001:
        activity = {"create": 1, "read": 2, "update": 3, "delete": 4}.get(
            get("operation"), 1 if code == "11" else 0)
    if cls == 4001 and not get("direction"):
        activity = 0
    status = (get("status", "result", "res") or "").lower()
    outcome = {"success": 1, "accepted": 1, "failure": 2, "failed": 2}.get(status, 0)
    outcome = {"4624": 1, "4625": 2}.get(code, outcome)
    flags = []
    meta = {k: v for k, v in fields.items() if k not in {
        "timestamp", "host", "actor_user", "process_parent", "process_entity_id",
        "network_community_id", "file_hash_sha256", "source_tz", "flags", "clock_jump_ms"}}
    if stamp is None:
        flags.extend(["AMBIGUOUS", "ORDER_UNCERTAIN"])
    security_jump = code == "4616" and provider in (
        "", "security-auditing", "microsoft-windows-security-auditing")
    kernel_jump = code == "1" and provider in ("kernel-general", "microsoft-windows-kernel-general")
    if security_jump or kernel_jump:
        before, _ = instant(get("PreviousTime", "OldTime", "old_time", "previous_time"), tz)
        after, _ = instant(get("NewTime", "new_time"), tz)
        meta["clock_change"] = "4616" if security_jump else "Kernel-General/1"
        if before is None or after is None:
            flags.extend(["AMBIGUOUS", "ORDER_UNCERTAIN"])
        else:
            meta["clock_jump_ms"] = after - before
            if after != before:
                flags.append("ORDER_UNCERTAIN")
            if after < before:
                flags.append("AMBIGUOUS")

    target = get("target_user", "TargetUserName", "acct")
    if target:
        meta["target_user"] = target
    if image := get("Image", "NewProcessName", "exe", "process_basename"):
        meta["process_basename"] = re.split(r"[/\\]", image)[-1].lower()
    meta.update(parser=record.parser, fallback_used=record.parser == "generic_text",
                flags=sorted(set(flags)))
    sha = get("file_hash_sha256")
    if sha and not re.fullmatch("[0-9a-fA-F]{64}", sha):
        meta["invalid_file_hash"] = sha
        sha = None
    return (event_id, source_id, cls // 1000, cls, activity, cls * 100 + activity, outcome,
            stamp, raw, tz, get("host", "hostname", "Computer") or host_hint,
            get("actor_user", "SubjectUserName", "User", "user", "auid"),
            get("process_parent", "ParentProcessGuid"), get("process_entity_id", "ProcessGuid"),
            sha.lower() if sha else None, get("network_community_id", "community_id"),
            json.dumps(meta, sort_keys=True, allow_nan=False))
