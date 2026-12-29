"""Check that sealed v1 data moves without re-parsing or re-sealing."""
import json
import sqlite3
from contextlib import closing
from uuid import UUID, uuid4, uuid5

import pytest

from backend.app.custody import Case, SCHEMA, append, check, digest, head, sealed, sha, sources
from backend.app.migrate import migrate


def test_empty_v1(tmp_path):
    with closing(sqlite3.connect(tmp_path / "case.sqlite3")) as db:
        db.executescript(SCHEMA.with_name("schema_v1.sql").read_text(encoding="utf-8"))
    with Case(tmp_path).transaction() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2


def test_migrate(tmp_path):
    source = tmp_path / "old"
    dest = tmp_path / "new"
    (source / "evidence").mkdir(parents=True)
    payload = b"hello"
    sid = str(uuid4())
    eid = str(uuid5(UUID(sid), "0:5"))
    (source / "evidence" / sid).write_bytes(payload)
    path = source / "case.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.executescript(SCHEMA.with_name("schema_v1.sql").read_text(encoding="utf-8"))
        db.execute("INSERT INTO source_files VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (sid, "a.txt", 5, sha(payload), 1, "test", "test", "generic_text", "1", 1, "{}"))
        db.execute("INSERT INTO raw_events VALUES(?,?,?,?,?,?,?,?,?)",
                   (eid, sid, 0, 5, 1, "line", payload, sha(payload), 0))
        db.execute("INSERT INTO normalized_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (eid, sid, 0, 0, 0, 0, 0, *([None] * 9), '{"flags":["AMBIGUOUS"]}'))
        record = dict(db.execute("SELECT r.*, n.* FROM raw_events r JOIN normalized_events n "
                                 "USING(event_id,source_file_id)").fetchone())
        del record["payload"]
        records_digest = digest(record)
        db.execute("UPDATE source_files SET details=?", (json.dumps(dict(records=1,
                                                                         records_digest=records_digest)),))
        files = sources(db)
        append(db, "test", "ingest", dict(source_file_id=sid, source_digest=digest(files[0]),
                                           sha256=sha(payload)))
        manifest = dict(version=1, bundle_id=str(uuid4()), files=files)
        previous = append(db, "test", "seal", dict(manifest=manifest, bundle_sha256=digest(manifest),
                                                   records_sha256=digest({sid: records_digest})))
        db.commit()

    original_hash = sha(path.read_bytes())
    with pytest.raises(ValueError, match="migrate"):
        Case(source)
    result = migrate(source, dest)
    assert sha(path.read_bytes()) == original_hash and result["previous"] == previous
    case = Case(dest)
    with case.transaction() as db, case.analytics(db) as analytics:
        assert result["checkpoint"] == head(db)
        assert sealed(db)["manifest"] == manifest
        assert check(case, db, sealed(db)) == ([], {sid: records_digest}, 1)
        assert analytics.execute("SELECT event_id FROM normalized_events").fetchone()[0] == eid
    with pytest.raises(ValueError):
        migrate(source, dest)
    (source / "evidence" / sid).write_bytes(b"Hello")
    with pytest.raises(ValueError, match="record"):
        migrate(source, tmp_path / "rejected")
    assert not (tmp_path / "rejected").exists()
