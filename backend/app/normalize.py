"""Lean event projection. Never infer missing dates or use the workstation zone."""
import json
import re
from datetime import datetime, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pyarrow as pa

# Keep even all-null columns typed identically in every source partition.
EVENT_SCHEMA = pa.schema([
    ("event_id", pa.string()), ("source_file_id", pa.string()),
    ("category_uid", pa.int32()), ("class_uid", pa.int32()),
    ("activity_id", pa.int32()), ("type_uid", pa.int32()),
    ("status_id", pa.int32()), ("time", pa.int64()),
    ("raw_ts_string", pa.string()), ("source_tz", pa.string()),
    ("host", pa.string()), ("actor_user", pa.string()),
    ("process_parent", pa.string()), ("process_entity_id", pa.string()),
    ("file_hash_sha256", pa.string()), ("network_community_id", pa.string()),
    ("metadata", pa.string()),
])

CLASSES = {"auth": 3002, "login": 3002, "process": 1007, "file": 1001, "network": 4001}
AUDIT = {"EXECVE": 1007, "PATH": 1001, "USER_LOGIN": 3002, "USER_AUTH": 3002,
         "SOCKADDR": 4001}


def _timezone(zone):
    if zone in ("Z", "UTC"):
        return timezone.utc
    if re.fullmatch(r"[+-]\d\d:?[0-5]\d", zone):
        if int(zone[1:3]) > 23:
            raise ValueError("invalid timezone")
        return datetime.fromisoformat("2000-01-01T00:00" + zone).tzinfo
    return ZoneInfo(zone)


def instant(value, zone=None):
    raw = str(value) if value is not None else ""
    try:
        if re.fullmatch(r"\d{9,10}(\.\d+)?|\d{13}", raw):
            return int(Decimal(raw) * (1 if len(raw) == 13 and "." not in raw else 1000)), "UTC"
        if not re.search(r"[T ]\d\d:\d\d", raw):
            return None, zone
        dt = datetime.fromisoformat(raw.removesuffix(" UTC"))
        if dt.tzinfo is None and raw.endswith(" UTC"):
            zone = "UTC"
        if dt.tzinfo is not None:
            suffix = re.search(r"(?:Z|[+-]\d\d:?\d\d)$", raw.removesuffix(" UTC"))
            zone = suffix[0] if suffix else dt.strftime("%z")
        elif zone:
            dt = dt.replace(tzinfo=_timezone(zone))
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
    hint = get("source_tz") or zone
    stamp, tz = instant(raw, hint)
    code = get("EventID", "event_code", "event_id")
    provider = (get("provider", "Provider") or "").lower()
    domain = (get("domain", "event_type", "type") or "").lower()
    cls = CLASSES.get(domain, AUDIT.get(get("audit_type"), 0))
    channel = (get("channel", "Channel") or "").lower()
    security = channel in ("", "security") and provider in (
        "", "security-auditing", "microsoft-windows-security-auditing")
    if security and code in ("4624", "4625"):
        cls = 3002
    elif security and code == "4688":
        cls = 1007
    elif provider in ("sysmon", "microsoft-windows-sysmon"):
        cls = {"1": 1007, "3": 4001, "11": 1001}.get(code, cls)
    if (get("program") or "").split("[", 1)[0] == "sshd":
        cls = 3002
    activity = {3002: 1, 1007: 1, 1001: 1, 4001: 1}.get(cls, 0)
    if cls == 1001:
        activity = {"create": 1, "read": 2, "update": 3, "delete": 4}.get(
            get("operation"), 1 if code == "11" else 0)
    if cls == 4001 and not get("direction"):
        activity = 0
    status = (get("status", "result", "res") or "").lower().strip("'\"")
    outcome = {"success": 1, "accepted": 1, "failure": 2, "failed": 2}.get(status, 0)
    if security:
        outcome = {"4624": 1, "4625": 2}.get(code, outcome)
    flags = []
    meta = {k: v for k, v in fields.items() if k not in {
        "timestamp", "host", "actor_user", "process_parent", "process_entity_id",
        "network_community_id", "file_hash_sha256", "source_tz", "flags",
        "clock_jump_ms", "clock_change", "clock_before_ms", "clock_after_ms",
        "time_candidates_ms", "time_conflict", "time_hint"}}
    # Use the same metadata fields for JSON/CSV exports and binary Windows events.
    for canonical, alias in (("EventID", "event_code"), ("channel", "Channel"),
                             ("provider", "Provider"), ("EventRecordID", "event_record_id")):
        if get(canonical) is None and get(alias) is not None:
            meta[canonical] = get(alias)
    if stamp is None:
        flags.extend(["AMBIGUOUS", "ORDER_UNCERTAIN"])
        if raw and hint:
            try:
                local = datetime.fromisoformat(raw)
                zoneinfo = _timezone(hint)
                choices = [local.replace(tzinfo=zoneinfo, fold=f).astimezone(timezone.utc) for f in (0, 1)]
                # Discard nonexistent spring-forward times by round-tripping.
                meta["time_candidates_ms"] = sorted({instant(t.isoformat())[0] for t in choices
                    if t.astimezone(zoneinfo).replace(tzinfo=None) == local})
            except (ValueError, OverflowError, ZoneInfoNotFoundError, OSError, TypeError):
                pass
    elif hint and raw and (raw.endswith(" UTC") or re.search(r"(?:Z|[+-]\d\d:?\d\d)$", raw)):
        try:
            local = datetime.fromtimestamp(stamp / 1000, tz=timezone.utc).astimezone(_timezone(hint))
            conflict = local.utcoffset() != _timezone(tz).utcoffset(None)
        except (ValueError, OverflowError, ZoneInfoNotFoundError, OSError, TypeError):
            conflict = True
        if conflict:
            meta.update(time_conflict=True, time_hint=hint)
            flags.extend(["AMBIGUOUS", "ORDER_UNCERTAIN"])
    security_jump = code == "4616" and security
    kernel_jump = code == "1" and channel in ("", "system") and provider in (
        "kernel-general", "microsoft-windows-kernel-general")
    if security_jump or kernel_jump:
        before, _ = instant(get("PreviousTime", "OldTime", "old_time", "previous_time"), tz)
        after, _ = instant(get("NewTime", "new_time"), tz)
        meta["clock_change"] = "4616" if security_jump else "Kernel-General/1"
        if before is None or after is None:
            flags.extend(["AMBIGUOUS", "ORDER_UNCERTAIN"])
        else:
            meta.update(clock_before_ms=before, clock_after_ms=after)
            meta["clock_jump_ms"] = after - before
            if after != before:
                flags.append("ORDER_UNCERTAIN")
            if after < before:
                flags.append("AMBIGUOUS")

    target = get("target_user", "TargetUserName", "acct")
    if not get("target_user") and target and get("TargetDomainName") and "\\" not in target:
        target = get("TargetDomainName") + "\\" + target
    if target:
        meta["target_user"] = target
    if image := get("Image", "NewProcessName", "exe", "process_basename"):
        meta["process_basename"] = re.split(r"[/\\]", image)[-1].lower()
    meta.update(parser=record.parser, fallback_used=record.parser == "generic_text",
                flags=sorted(set(flags)))
    if get("boot_id", "BootId"):
        meta["boot_id"] = get("boot_id", "BootId")
    if get("session", "TargetLogonId", "LogonId", "ses"):
        meta["session"] = get("session", "TargetLogonId", "LogonId", "ses")
    sha = get("file_hash_sha256")
    if not sha and (match := re.search(r"(?:^|,)\s*SHA256=([a-f0-9]{64})(?:,|$)", get("Hashes") or "", re.I)):
        sha = match[1]
    if sha and not re.fullmatch("[0-9a-fA-F]{64}", sha):
        meta["invalid_file_hash"] = sha
        sha = None
    return dict(
        event_id=event_id, source_file_id=source_id, category_uid=cls // 1000,
        class_uid=cls, activity_id=activity, type_uid=cls * 100 + activity,
        status_id=outcome, time=stamp, raw_ts_string=raw, source_tz=tz,
        host=get("host", "hostname", "Computer") or host_hint,
        actor_user=get("actor_user", "SubjectUserName", "User", "user", "auid"),
        process_parent=get("process_parent", "ParentProcessGuid"),
        process_entity_id=get("process_entity_id", "ProcessGuid"),
        file_hash_sha256=sha.lower() if sha else None,
        network_community_id=get("network_community_id", "community_id"),
        metadata=json.dumps(meta, sort_keys=True, allow_nan=False),
    )
