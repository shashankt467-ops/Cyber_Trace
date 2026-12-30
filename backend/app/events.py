"""Immutable per-source Parquet pairs and embedded DuckDB read sessions."""
import hashlib
import json
import os
from contextlib import ExitStack, contextmanager
from itertools import islice
from uuid import UUID, uuid5

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
import rfc8785

from .normalize import EVENT_SCHEMA

# Raw bytes live exactly once in evidence/<uuid>. The sidecar indexes those bytes.
RAW_SCHEMA = pa.schema([
    ("event_id", pa.string()), ("source_file_id", pa.string()),
    ("byte_offset", pa.int64()), ("byte_length", pa.int64()),
    ("ordinal", pa.int64()), ("locator_kind", pa.string()),
    ("sha256", pa.string()), ("recovered", pa.int8()),
])
SCHEMAS = {"events": EVENT_SCHEMA, "provenance": RAW_SCHEMA}
BATCH_SIZE = 4096


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_parts(case, sid, rows, created):
    """Publish only by committing the ingest receipt after both files are durable."""
    with ExitStack() as stack:
        streams = {}
        for kind in SCHEMAS:
            stream = stack.enter_context(case.part(sid, kind).open("xb"))
            created.append((sid, kind))
            streams[kind] = stream
        with ExitStack() as handles:
            writers = {}
            for kind, schema in SCHEMAS.items():
                writer = pq.ParquetWriter(streams[kind], schema, compression="zstd")
                writers[kind] = handles.enter_context(writer)
            while batch := list(islice(rows, BATCH_SIZE)):
                for kind, schema in SCHEMAS.items():
                    writers[kind].write_table(pa.Table.from_pylist(batch, schema=schema))
        for stream in streams.values():
            stream.flush()
            os.fsync(stream.fileno())
    return {kind: file_hash(case.part(sid, kind)) for kind in SCHEMAS}


def read_rows(case, sid):
    with ExitStack() as stack:
        streams = []
        for kind, schema in SCHEMAS.items():
            part = stack.enter_context(pq.ParquetFile(case.part(sid, kind)))
            if part.schema_arrow != schema:
                raise ValueError("invalid partition schema")
            streams.append(part.iter_batches(batch_size=BATCH_SIZE, use_threads=False))
        for events, locators in zip(*streams, strict=True):
            for event, raw in zip(events.to_pylist(), locators.to_pylist(), strict=True):
                if (event["source_file_id"] != sid or raw["source_file_id"] != sid
                        or event["event_id"] != raw["event_id"]):
                    raise ValueError("unmatched provenance")
                yield event | raw


def record_digest(case, sid, data, errors):
    """Rehash original slices and the full logical record, including normalized fields."""
    h = hashlib.sha256()
    namespace = UUID(sid)
    seen = set()
    for record in read_rows(case, sid):
        start, size = record["byte_offset"], record["byte_length"]
        eid = record["event_id"]
        if (start < 0 or size <= 0 or start + size > len(data) or eid in seen
                or str(uuid5(namespace, f"{start}:{size}")) != eid
                or hashlib.sha256(data[start:start+size]).hexdigest() != record["sha256"]):
            errors.append("raw:" + eid)
        seen.add(eid)
        h.update(rfc8785.dumps(record))
    return h.hexdigest(), len(seen)


@contextmanager
def session(case, source_ids, *, materialize=False):
    """Only registered immutable files may be scanned. Never glob the case directory."""
    paths = {kind: [str(case.part(sid, kind)) for sid in source_ids] for kind in SCHEMAS}
    with duckdb.connect(":memory:", config={
        "autoinstall_known_extensions": "false", "autoload_known_extensions": "false",
        "threads": "2", "temp_directory": "", "cache_local_files": "true",
    }) as db:
        db.execute("SET parquet_metadata_cache = true")
        db.execute("SET allowed_paths = ?", [paths["events"] + paths["provenance"]])
        db.execute("SET enable_external_access = false")
        projection = "parquet_events" if materialize else "normalized_events"
        for kind, view in (("events", projection), ("provenance", "raw_events")):
            if paths[kind]:
                db.read_parquet(paths[kind], hive_partitioning=False).create_view(view)
            else:
                db.register(view, SCHEMAS[kind].empty_table())
        if materialize:
            # Opt in for repeated scans on a bounded case. No persistent second copy.
            db.execute("CREATE TEMP TABLE normalized_events AS SELECT * FROM parquet_events")
        yield db


def lookup(db, event_id):
    row = db.execute("""SELECT n.*, r.byte_offset, r.byte_length, r.ordinal,
                            r.locator_kind, r.sha256
                         FROM normalized_events n JOIN raw_events r
                         USING(event_id,source_file_id) WHERE n.event_id=?""", [str(event_id)]).fetchone()
    return dict(zip([field[0] for field in db.description], row)) if row else None


def validate_citations(db, claims, edges=()):
    """Resolve each citation against the case's hash-checked provenance, in one batch."""
    references = {}
    owners = set()
    claim_ids = set()
    for claim in claims:
        refs = claim.get("evidence_refs")
        owner = claim.get("finding_id") or claim.get("gap_id")
        if not owner or owner in claim_ids or not isinstance(refs, list) or not refs:
            raise ValueError("missing evidence")
        claim_ids.add(owner)
        if claim.get("disposition") == "SUPPRESSED":
            policy = claim.get("suppression")
            if not isinstance(policy, dict) or not all(
                    isinstance(policy.get(key), str) and policy[key].strip()
                    for key in ("policy_id", "version", "reason")):
                raise ValueError("missing suppression reason")
        for ref in refs:
            if not isinstance(ref, dict) or not ref.get("role"):
                raise ValueError("invalid evidence")
            eid = ref["event_id"]
            locator = tuple(ref[k] for k in RAW_SCHEMA.names[1:-1])
            if references.setdefault(eid, locator) != locator:
                raise ValueError("inconsistent evidence")
            owners.add((owner, eid, ref["sha256"]))
    for edge in edges:
        data = edge["data"]
        owner = data.get("finding_id") or data.get("gap_id")
        if (owner, edge["event_id"], edge["sha256"]) not in owners:
            raise ValueError("uncited edge")
    if references:
        rows = db.execute("""
            SELECT event_id, source_file_id, byte_offset, byte_length, ordinal, locator_kind, sha256
            FROM raw_events WHERE event_id IN (SELECT unnest(?))
        """, [list(references)]).fetchall()
        if len(rows) != len(references) or any(references[row[0]] != row[1:] for row in rows):
            raise ValueError("unverified evidence")


def timeline(db, *, from_ms=None, to_ms=None, host=None, class_uid=None, search=None,
             clock_jumps=False, limit=100):
    """UTC milliseconds, half-open interval, literal search and stable ordering."""
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    clauses, values = [], []
    for predicate, value in (("time >= ?", from_ms), ("time < ?", to_ms),
                             ("host = ?", host), ("class_uid = ?", class_uid),
                             ("contains(lower(metadata), lower(?))", search)):
        if value is not None:
            clauses.append(predicate)
            values.append(value)
    if clock_jumps:
        clauses.append("""json_extract_string(metadata, '$.clock_change')
                       IN ('4616', 'Kernel-General/1')""")
    # Only fixed predicates enter SQL. All filter values, including LIMIT, are bound.
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    rows = db.execute("SELECT * FROM normalized_events" + where +
                      " ORDER BY time NULLS LAST, event_id LIMIT ?", [*values, limit]).fetchall()
    result = [dict(zip(EVENT_SCHEMA.names, row, strict=True)) for row in rows]
    for row in result:
        row["metadata"] = json.loads(row["metadata"])
    return result
