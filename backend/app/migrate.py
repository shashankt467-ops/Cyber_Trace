"""Copy a Phase 1 SQLite case to a separate hybrid case without rewriting history."""
import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from . import events
from .custody import (Case, append, case_part, check, head, ledger, reparse,
                      sealed, validate_legacy)


def legacy_records(db, sid, data):
    for row in db.execute("""SELECT r.*, n.* FROM raw_events r
            LEFT JOIN normalized_events n USING(event_id,source_file_id)
            WHERE r.source_file_id=? ORDER BY r.byte_offset,r.byte_length""", (sid,)):
        record = dict(row)
        start = record["byte_offset"]
        if (record.pop("payload") != data[start:start + record["byte_length"]]
                or record["metadata"] is None):
            raise ValueError("invalid legacy record")
        yield record


def copy_case(old, source, dest, actor):
    validate_legacy(old)
    if (old.execute("PRAGMA user_version").fetchone()[0] != 1
            or old.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
            or old.execute("PRAGMA foreign_key_check").fetchone()):
        raise ValueError("invalid legacy database")
    if old.execute("""SELECT 1 FROM analysis_runs UNION ALL SELECT 1 FROM gap_events
                      UNION ALL SELECT 1 FROM findings UNION ALL SELECT 1 FROM evidence_refs
                      LIMIT 1""").fetchone():
        raise ValueError("only Phase 1 cases without analysis results can be migrated")
    errors, files, _ = ledger(None, old, sealed(old), legacy=True)
    if errors:
        raise ValueError("invalid legacy chain or manifest")
    hashes = {}
    with dest.ingest_transaction() as (db, created):
        db.executemany("INSERT INTO source_files VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       old.execute("SELECT * FROM source_files"))
        db.executemany("INSERT INTO audit_chain VALUES(?,?,?,?,?,?,?)",
                       old.execute("SELECT * FROM audit_chain ORDER BY seq"))
        for source_file in files:
            sid = source_file["source_file_id"]
            data = case_part(source, sid, "evidence").read_bytes()
            with dest.evidence(sid).open("xb") as out:
                created.append((sid, "evidence"))
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            hashes[sid] = events.write_parts(dest, sid, legacy_records(old, sid, data), created)
        checkpoint = append(db, actor, "storage_upgrade", {"parquet_sha256": hashes})
        # Recompute from the new files against the original digests and seal.
        errors, _, count = check(dest, db, sealed(db))
        if errors:
            raise ValueError("migration integrity failure: " + ", ".join(errors))
        return dict(previous=head(old), checkpoint=checkpoint, records=count)


def migrate(source, destination, actor="local-operator"):
    source = Path(source).resolve(strict=True)
    destination = Path(destination).resolve()
    database = source / "case.sqlite3"
    if reparse(database) or destination.exists() or destination.is_relative_to(source):
        raise ValueError("use an existing safe source and a fresh destination outside it")
    with TemporaryDirectory(dir=destination.parent) as staging:
        dest = Case(Path(staging) / "case")
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as old:
            old.row_factory = sqlite3.Row
            old.execute("BEGIN")
            result = copy_case(old, source, dest, actor)
        dest.root.rename(destination)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(migrate(args.source, args.destination, os.getenv("CYBERTRACE_ACTOR", "local-operator"))))
