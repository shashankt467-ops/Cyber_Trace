"""One writer, one case. Checkpoint trust comes from outside the case directory."""
import hashlib
import json
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import UUID

import rfc8785
from fastapi import HTTPException

SCHEMA = Path(__file__).resolve().parents[1] / "schema.sql"
ZERO = "0" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(obj):
    return sha(rfc8785.dumps(obj))


def now():
    return time.time_ns() // 1_000_000


def schema_digest(db):
    return digest([list(row) for row in db.execute(
        "SELECT type,name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name")])


def reparse(path):
    return path.is_symlink() or path.is_junction() or (
        path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class Case:
    def __init__(self, root):
        self.directory = Path(root).resolve() / "evidence"
        self.path = self.directory.parent / "case.sqlite3"
        self.directory.mkdir(parents=True, exist_ok=True)
        if reparse(self.directory) or reparse(self.path):
            raise ValueError("unsafe case storage")
        script = SCHEMA.read_text(encoding="utf-8")
        with closing(sqlite3.connect(":memory:")) as reference:
            reference.executescript(script)
            self.expected_schema = schema_digest(reference)
        with closing(sqlite3.connect(self.path)) as db:
            if not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                db.executescript(script)

    def evidence(self, source_id):
        root = self.directory
        if str(UUID(source_id)) != source_id or reparse(root) or root.resolve() != root:
            raise ValueError("unsafe evidence path")
        path = root / source_id
        if reparse(path) or not path.resolve().is_relative_to(root):
            raise ValueError("unsafe evidence path")
        return path

    @contextmanager
    def transaction(self, write=False):
        if reparse(self.path):
            raise ValueError("unsafe database path")
        with closing(sqlite3.connect(self.path, timeout=30)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA recursive_triggers=ON")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db


def head(db):
    row = db.execute("SELECT seq,entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
    return dict(row) if row else {"seq": 0, "entry_hash": ZERO}


def append(db, actor, action, details):
    prev = head(db)
    entry = dict(seq=prev["seq"]+1, utc_ms=now(), actor=actor, action=action,
                 details=details, prev_hash=prev["entry_hash"])
    entry["entry_hash"] = digest(entry)
    db.execute("""INSERT INTO audit_chain VALUES
               (:seq,:utc_ms,:actor,:action,:details,:prev_hash,:entry_hash)""",
               {**entry, "details": rfc8785.dumps(details).decode()})
    return head(db)


def sealed(db):
    row = db.execute("SELECT details FROM audit_chain WHERE action=?", ("seal",)).fetchone()
    return json.loads(row[0]) if row else None


def sources(db):
    rows = []
    for row in db.execute("SELECT * FROM source_files ORDER BY source_file_id"):
        rows.append({**row, "details": json.loads(row["details"])})
    return rows


def record_digest(db, sid, data, errors):
    h = hashlib.sha256()
    n = 0
    for record in db.execute("""SELECT r.*, n.* FROM raw_events r
            LEFT JOIN normalized_events n USING(event_id,source_file_id)
            WHERE r.source_file_id=? ORDER BY r.byte_offset,r.byte_length""", (sid,)):
        start = record["byte_offset"]
        raw = data[start:start + record["byte_length"]]
        if raw != record["payload"] or sha(raw) != record["sha256"]:
            errors.append("raw:" + record["event_id"])
        obj = dict(record)
        del obj["payload"]
        if obj["metadata"] is None:
            errors.append("missing_projection")
        h.update(rfc8785.dumps(obj))
        n += 1
    return h.hexdigest(), n


def check(case, db, seal=None):
    """Rebuild hashes independently of uploaded metadata. Never update suspect evidence."""
    errors = []
    if schema_digest(db) != case.expected_schema:
        errors.append("schema")
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        errors.append("sqlite")
    prev = ZERO
    receipts = {}
    seals = 0
    for seq, row in enumerate(db.execute("SELECT * FROM audit_chain ORDER BY seq"), 1):
        entry = dict(row)
        claimed = entry.pop("entry_hash")
        details = entry["details"] = json.loads(entry["details"])
        if entry["seq"] != seq or entry["prev_hash"] != prev or digest(entry) != claimed:
            errors.append("audit_chain")
        prev = claimed
        if entry["action"] == "ingest":
            if seals or details["source_file_id"] in receipts:
                errors.append("ingest_order")
            receipts[details["source_file_id"]] = details
        elif entry["action"] == "seal":
            seals += 1
    files = sources(db)
    if set(receipts) != {f["source_file_id"] for f in files} or seals != int(seal is not None):
        errors.append("custody")
    if seal:
        manifest = seal["manifest"]
        if files != manifest["files"] or digest(manifest) != seal["bundle_sha256"]:
            errors.append("manifest")

    record_hashes = {}
    count = 0
    for source in files:
        sid = source["source_file_id"]
        try:
            data = case.evidence(sid).read_bytes()
        except (OSError, ValueError):
            errors.append("unreadable:" + sid)
            continue
        if len(data) != source["byte_size"] or sha(data) != source["sha256"]:
            errors.append("file:" + sid)
        record_hashes[sid], n = record_digest(db, sid, data, errors)
        count += n
        if n != source["details"]["records"] or receipts.get(sid, {}).get("source_digest") != digest(source):
            errors.append("source:" + sid)
        if record_hashes[sid] != source["details"]["records_digest"]:
            errors.append("records:" + sid)
    if seal and digest(record_hashes) != seal["records_sha256"]:
        errors.append("sealed_records")
    return sorted(set(errors)), record_hashes, count


def ensure_integrity(errors):
    if errors:
        raise HTTPException(409, "INTEGRITY_FAILURE")
