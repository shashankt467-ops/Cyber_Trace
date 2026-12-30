"""Record framing. All offsets refer to the unmodified upload."""
import csv
import io
import json
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fastapi import HTTPException
from evtx import PyEvtxParser
from .boundary import unique_keys

csv.field_size_limit(1048576)


@dataclass
class Record:
    offset: int
    payload: bytes
    ordinal: int
    parser: str
    fields: dict
    kind: str = "line"


TS = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
MONTH = r"[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d"
STAMP = re.compile(rf"{TS}|{MONTH}")
SYSLOG = re.compile(rf"^(?:<(\d{{1,3}})>(?:1 )?)?({TS}|{MONTH}) (\S+) ([\w./-]+(?:\[\d+\])?):? (.*)$")
AUDIT = re.compile(r"\btype=(\w+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\)")
LEVEL = re.compile(r"\b(DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|CRITICAL|FATAL|ALERT|EMERG)\b", re.I)
HOST = re.compile(r"\b(?:host(?:name)?|node)\s*[=:]\s*([\w.-]+)", re.I)


def text_fields(line):
    host = HOST.search(line)
    level = LEVEL.search(line)
    fields = {"host": host[1] if host else None, "severity": level[0].upper() if level else None}
    if m := AUDIT.search(line):
        fields.update({key: value.strip('"\'') for key, value in
                       re.findall(r'(\w+)=("[^"]*"|\S+)', line[m.end():])})
        fields.update(audit_type=m[1], timestamp=m[2], serial=m[3], message=line[m.end():].strip())
        return "auditd", fields
    if (m := SYSLOG.match(line)) and (m[1] or ":" in line[m.start(4):m.end(4)+1]
                                     or re.fullmatch(MONTH, m[2])):
        fields.update(timestamp=m[2], host=m[3], program=m[4], message=m[5])
        if m[4].split("[", 1)[0] == "sshd":
            login = re.match(r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+\b", m[5])
            if login:
                fields.update(status=login[1].lower(), target_user=login[2], src_ip=login[3])
        if m[1]:
            fields["severity"] = int(m[1]) % 8
        return "syslog", fields
    stamp = STAMP.search(line)
    if stamp and not host:
        token = re.match(r"\s+([\w.-]+)(?=\s)", line[stamp.end():])
        if token and not LEVEL.fullmatch(token[1]):
            fields["host"] = token[1]
    fields.update(message=line, timestamp=stamp[0] if stamp else None)
    return "generic_text", fields


def array_records(text, bom):
    # Advance the byte cursor once, even for non-ASCII and pretty-printed JSON.
    decoder = json.JSONDecoder()
    cursor, offset = 0, bom
    start = text.index("[") + 1
    while True:
        start = re.compile(r"\s*").match(text, start).end()
        if text[start] == "]":
            return
        obj, end = decoder.raw_decode(text, start)
        offset += len(text[cursor:start].encode())
        data = text[start:end].encode()
        yield offset, data, obj
        cursor, offset = end, offset + len(data)
        start = re.compile(r"\s*").match(text, end).end()
        if text[start] == "]":
            return
        start += 1


def evtx_records(data):
    # Match the Rust decoder's header ID and UTC timestamp to one exact binary span.
    spans = {}
    for chunk in range(4096, len(data)-65535, 65536):
        if data[chunk:chunk+8] != b"ElfChnk\0":
            continue
        end = struct.unpack_from("<I", data, chunk+48)[0]
        if not 512 <= end <= 65536:
            raise ValueError("chunk bounds")
        pos = chunk + 512
        while pos + 28 <= chunk + end:
            magic, size, rid, ticks = struct.unpack_from("<IIQQ", data, pos)
            if magic != 0x2A2A or size < 28 or pos+size > chunk+end:
                raise ValueError("invalid record")
            if struct.unpack_from("<I", data, pos+size-4)[0] != size:
                raise ValueError("record trailer")
            key = rid, ticks // 10000 - 11644473600000
            if key in spans:
                raise ValueError("ambiguous record")
            spans[key] = (pos, size)
            pos += size
    parser = PyEvtxParser(io.BytesIO(data), number_of_threads=1, separate_json_attributes=True)
    for i, row in enumerate(parser.records_json(), 1):
        dt = datetime.fromisoformat(row["timestamp"].removesuffix(" UTC"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        elapsed = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
        key = row["event_record_id"], elapsed // timedelta(milliseconds=1)
        offset, size = spans.pop(key)
        event = json.loads(row["data"])["Event"]
        sys = event["System"]
        body = event.get("EventData") or {}
        fields = dict(body) if isinstance(body, dict) else {"data": body}
        code = sys.get("EventID")
        fields.update(EventID=code.get("#text") if isinstance(code, dict) else code,
                      EventRecordID=sys.get("EventRecordID", key[0]),
                      timestamp=sys.get("TimeCreated_attributes", {}).get("SystemTime") or row["timestamp"],
                      host=sys.get("Computer"), channel=sys.get("Channel"),
                      provider=sys.get("Provider_attributes", {}).get("Name"))
        yield Record(offset, data[offset:offset+size], i, "evtx", fields, "record")
    if spans:
        raise ValueError("unmatched records")


def _object(items):
    try:
        return unique_keys(items)
    except ValueError:
        raise HTTPException(422, "DUPLICATE_JSON_KEY") from None


def records(data, name):
    if data.startswith(b"ElfFile\0"):
        try:
            yield from evtx_records(data)
        except (ValueError, TypeError, KeyError, RuntimeError, OSError, AttributeError, OverflowError):
            raise HTTPException(422, "INVALID_EVTX") from None
        return
    if b"\0" in data or name.lower().endswith(".evtx"):
        raise HTTPException(415, "UNSUPPORTED_BINARY")

    bom = 3 if data.startswith(b"\xef\xbb\xbf") else 0
    text = data[bom:].decode("utf-8", "replace")
    if (text.lstrip().startswith(("[", "{")) and "\ufffd" not in text
            and not name.lower().endswith((".jsonl", ".ndjson"))):
        try:
            obj = json.loads(text, object_pairs_hook=_object)
        except ValueError:
            pass
        else:
            if isinstance(obj, list):
                for i, (pos, raw, item) in enumerate(array_records(text, bom), 1):
                    fields = item if isinstance(item, dict) else {"value": item}
                    yield Record(pos, raw, i, "json", fields, "record")
            else:
                yield Record(bom, data[bom:], 1, "json", obj, "record")
            return

    lines = data[bom:].splitlines(keepends=True)
    if any(len(line) > 1048576 for line in lines):
        raise HTTPException(413, "RECORD_LIMIT")
    if len(lines) > 1 and b"," in lines[0] and not lines[0].lstrip().startswith((b"{", b"[")):
        reader = csv.reader((line.decode("utf-8", "replace") for line in lines), strict=True)
        try:
            header = next(reader)
            if name.lower().endswith(".csv") and (len(set(header)) != len(header) or not all(header)):
                raise HTTPException(422, "INVALID_CSV_HEADER")
            if len(header) >= 2 and len(set(header)) == len(header) and (
                name.lower().endswith(".csv") or (
                    all(re.fullmatch(r"[\w.-]+", h) for h in header)
                    and len(next(csv.reader([lines[1].decode(errors="replace")]))) == len(header))
            ):
                pos, start = bom + sum(map(len, lines[:reader.line_num])), reader.line_num
                for i, row in enumerate(reader, 1):
                    raw = b"".join(lines[start:reader.line_num])
                    start = reader.line_num
                    if row:
                        if len(row) == len(header):
                            yield Record(pos, raw, i, "csv", dict(zip(header, row)), "record")
                        else:
                            yield Record(pos, raw, i, "generic_text", {"message": raw.decode(errors="replace")})
                    pos += len(raw)
                return
        except csv.Error:
            if name.lower().endswith(".csv"):
                raise HTTPException(422, "INVALID_CSV") from None
            # Unexpected text can resemble a CSV header. Resume at the failed row.
            if "start" in locals():
                lines, bom = lines[start:], pos

    pos = bom
    for i, raw in enumerate(lines, 1):
        line = raw.decode(errors="replace").rstrip("\r\n")
        if line.strip():
            obj = None
            if line.lstrip().startswith("{"):
                try:
                    obj = json.loads(line, object_pairs_hook=_object)
                except ValueError:
                    pass
            parser, fields = ("jsonl", obj) if isinstance(obj, dict) else text_fields(line)
            yield Record(pos, raw, i, parser, fields)
        pos += len(raw)
