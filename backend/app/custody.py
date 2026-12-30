"""One writer, one case. Checkpoint trust comes from outside the case directory."""
import hashlib
import json
import sqlite3
import stat
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import UUID

import pyarrow as pa
import rfc8785
from fastapi import HTTPException

from . import events
from .boundary import unique_keys

SCHEMA = Path(__file__).resolve().parents[1] / "schema.sql"
ZERO = "0" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def custody_object(data):
    # A receipt must have exactly one interpretation across readers.
    try:
        parsed = json.loads(data, object_pairs_hook=unique_keys)
        if not isinstance(parsed, dict):
            raise ValueError("invalid custody object")
        return parsed
    except RecursionError:
        raise ValueError("invalid custody object") from None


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


def case_part(case_root, source_id, kind):
    if kind not in (*events.SCHEMAS, "evidence") or str(UUID(source_id)) != source_id:
        raise ValueError("invalid case path")
    root = case_root / kind
    if reparse(root) or root.resolve() != root:
        raise ValueError("unsafe case directory")
    path = root / (source_id if kind == "evidence" else source_id + ".parquet")
    if reparse(path) or not path.resolve().is_relative_to(root):
        raise ValueError("unsafe evidence path")
    return path


class Case:
    def __init__(self, root, trusted_checkpoint=None):
        self.root = Path(root).resolve()
        self.trusted_checkpoint = Path(trusted_checkpoint) if trusted_checkpoint else None
        self.directory = self.root / "evidence"
        self.path = self.root / "case.sqlite3"
        self.root.mkdir(parents=True, exist_ok=True)
        if reparse(self.path):
            raise ValueError("unsafe case storage")
        script = SCHEMA.read_text(encoding="utf-8")
        with closing(sqlite3.connect(":memory:")) as reference:
            reference.executescript(script)
            self.expected_schema = schema_digest(reference)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            if not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                db.executescript(script)
            elif db.execute("PRAGMA user_version").fetchone()[0] == 1:
                upgrade_empty(db, script)
        for folder in [self.directory, *(self.root / kind for kind in events.SCHEMAS)]:
            folder.mkdir(exist_ok=True)
            if reparse(folder) or folder.resolve() != folder:
                raise ValueError("unsafe case directory")

    def part(self, source_id, kind):
        return case_part(self.root, source_id, kind)

    def evidence(self, source_id):
        return self.part(source_id, "evidence")

    def checkpoint_status(self, db):
        if self.trusted_checkpoint is None:
            return "MISSING"
        try:
            with self.trusted_checkpoint.open("rb") as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                return "MISMATCH"
            expected = custody_object(raw.decode("utf-8-sig"))
            if (set(expected) != {"seq", "entry_hash"} or type(expected["seq"]) is not int
                    or expected["seq"] < 1 or not isinstance(expected["entry_hash"], str)):
                return "MISMATCH"
            known = db.execute("SELECT entry_hash FROM audit_chain WHERE seq=?", (expected["seq"],)).fetchone()
            if not known or expected["entry_hash"] != known[0]:
                return "MISMATCH"
            return "MATCH" if expected == head(db) else "PREFIX_ONLY"
        except (OSError, ValueError, OverflowError, RecursionError):
            return "MISMATCH"

    def verified_sources(self, db):
        if self.checkpoint_status(db) == "MISMATCH":
            raise HTTPException(409, "INTEGRITY_FAILURE")
        errors, files, parts = ledger(self, db, sealed(db))
        ensure_integrity(errors)
        verify_parts(self, files, parts, errors)
        ensure_integrity(errors)
        # The partition hashes alone cannot prove the originals still match.
        for source in files:
            path = self.evidence(source["source_file_id"])
            if not path.is_file() or path.stat().st_size != source["byte_size"] or (
                    events.file_hash(path) != source["sha256"]):
                raise HTTPException(409, "INTEGRITY_FAILURE")
        return [f["source_file_id"] for f in files]

    @contextmanager
    def analytics(self, db, *, materialize=False):
        with events.session(self, self.verified_sources(db), materialize=materialize) as analytics:
            # Keep duplicate uploads in custody and Explorer. Only the earliest
            # identical capture under the same parsing context counts in rules.
            seen, entries = set(), []
            for row in db.execute("""SELECT source_file_id,sha256,parser,parser_version,details
                                     FROM source_files ORDER BY rowid"""):
                details = custody_object(row["details"])
                key = (row["sha256"], row["parser"], row["parser_version"],
                       details.get("source_tz"), details.get("host_hint"))
                entries.append((row["source_file_id"], row["sha256"], key not in seen))
                seen.add(key)
            analytics.execute("CREATE TEMP TABLE source_context(source_file_id VARCHAR, digest VARCHAR, original BOOLEAN)")
            if entries:
                analytics.execute("INSERT INTO source_context SELECT unnest(?),unnest(?),unnest(?)",
                                  [list(column) for column in zip(*entries)])
            analytics.execute("""CREATE TEMP VIEW detection_events AS SELECT n.*
                FROM normalized_events n SEMI JOIN source_context s
                ON n.source_file_id=s.source_file_id AND s.original""")
            yield analytics

    @contextmanager
    def ingest_transaction(self):
        created = []
        try:
            with self.transaction(write=True) as db:
                self.verified_sources(db)
                yield db, created
        except BaseException:
            for sid, kind in reversed(created):
                self.part(sid, kind).unlink(missing_ok=True)
            raise

    @contextmanager
    def transaction(self, write=False):
        if (reparse(self.root) or self.root.resolve() != self.root
                or reparse(self.path) or not self.path.is_file()):
            raise ValueError("unsafe database path")
        with closing(sqlite3.connect(self.path, timeout=30)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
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
    return custody_object(row[0]) if row else None


def sources(db):
    rows = []
    for row in db.execute("SELECT * FROM source_files ORDER BY source_file_id"):
        rows.append({**row, "details": custody_object(row["details"])})
    return rows


def validate_legacy(db):
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(SCHEMA.with_name("schema_v1.sql").read_text(encoding="utf-8"))
        if schema_digest(db) != schema_digest(reference):
            raise ValueError("unrecognized legacy schema")


def upgrade_empty(db, script):
    """An unused Phase 1 database can be upgraded without touching any evidence."""
    db.execute("BEGIN IMMEDIATE")
    validate_legacy(db)
    tables = ("evidence_refs", "findings", "gap_events", "analysis_runs", "normalized_events",
              "raw_events", "source_files", "audit_chain")
    # The identifiers here are constants, never names read from a case.
    if any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in tables):
        raise ValueError("Existing SQLite case. Run python -m backend.app.migrate OLD NEW first.")
    for table in tables:
        db.execute(f"DROP TABLE {table}")
    # executescript implicitly commits in legacy mode. Keep this replacement atomic.
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            if pending.strip() != "BEGIN IMMEDIATE;":
                db.execute(pending)
            pending = ""


def ledger(case, db, seal, *, legacy=False):
    errors, receipts, parts = [], {}, {}
    if not legacy and (schema_digest(db) != case.expected_schema or
                       db.execute("PRAGMA user_version").fetchone()[0] != 2):
        errors.append("schema")
    prev = ZERO
    seals = 0
    for seq, row in enumerate(db.execute("SELECT * FROM audit_chain ORDER BY seq"), 1):
        entry = dict(row)
        claimed = entry.pop("entry_hash")
        details = entry["details"] = custody_object(entry["details"])
        if (entry["seq"] != seq or entry["prev_hash"] != prev or digest(entry) != claimed
                or rfc8785.dumps(details).decode() != row["details"]):
            return errors + ["audit_chain"], [], {}
        prev = claimed
        if entry["action"] == "ingest":
            sid = details["source_file_id"]
            if seals or sid in receipts:
                errors.append("ingest_order")
            receipts[sid] = details
            if "parquet_sha256" in details:
                parts[sid] = details["parquet_sha256"]
        elif entry["action"] == "seal":
            seals += 1
        elif entry["action"] == "verify":
            if not seals or details.get("status") not in ("PASS", "UNANCHORED"):
                errors.append("verify_order")
        elif entry["action"] == "storage_upgrade":
            if parts or legacy:
                errors.append("storage_upgrade")
            parts = details["parquet_sha256"]
        else:
            errors.append("unknown_action")
    files = sources(db)
    if set(receipts) != {f["source_file_id"] for f in files} or seals != int(seal is not None):
        errors.append("custody")
    for source in files:
        sid = source["source_file_id"]
        receipt = receipts.get(sid, {})
        if receipt.get("source_digest") != digest(source) or receipt.get("sha256") != source["sha256"]:
            errors.append("source:" + sid)
    if seal:
        manifest = seal["manifest"]
        if files != manifest["files"] or digest(manifest) != seal["bundle_sha256"]:
            errors.append("manifest")
    return errors, files, parts


def verify_parts(case, files, parts, errors):
    """Check hashes over the entire files, including footers, before decoding."""
    if set(parts) != {f["source_file_id"] for f in files}:
        errors.append("partition_manifest")
    for source in files:
        sid = source["source_file_id"]
        for kind in events.SCHEMAS:
            try:
                if events.file_hash(case.part(sid, kind)) == parts.get(sid, {}).get(kind):
                    continue
            except (OSError, ValueError):
                pass
            errors.append(kind + ":" + sid)


def check(case, db, seal=None):
    errors, files, parts = ledger(case, db, seal)
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        errors.append("sqlite")
    if not errors:
        verify_parts(case, files, parts, errors)
    record_hashes = {}
    count = 0
    if errors:
        return sorted(set(errors)), record_hashes, count
    for source in files:
        sid = source["source_file_id"]
        try:
            data = case.evidence(sid).read_bytes()
            record_hashes[sid], n = events.record_digest(case, sid, data, errors)
        except (OSError, ValueError, pa.ArrowException):
            errors.append("unreadable:" + sid)
            continue
        if len(data) != source["byte_size"] or sha(data) != source["sha256"]:
            errors.append("file:" + sid)
        count += n
        if n != source["details"]["records"] or record_hashes[sid] != source["details"]["records_digest"]:
            errors.append("records:" + sid)
    if seal and digest(record_hashes) != seal["records_sha256"]:
        errors.append("sealed_records")
    return sorted(set(errors)), record_hashes, count


def ensure_integrity(errors):
    if errors:
        raise HTTPException(409, "INTEGRITY_FAILURE")
