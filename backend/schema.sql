-- CyberTrace PS2. One sealed bundle per database. SQLite >= 3.38 with JSON.
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
BEGIN IMMEDIATE;

CREATE TABLE source_files (
  source_file_id TEXT PRIMARY KEY,
  original_name TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
  sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  acquired_utc_ms INTEGER NOT NULL,
  acquired_by TEXT NOT NULL,
  origin TEXT NOT NULL,
  parser TEXT NOT NULL,
  parser_version TEXT NOT NULL,
  fallback_used INTEGER NOT NULL CHECK(fallback_used IN (0,1)),
  details TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details) AND json_type(details)='object')
) STRICT;
CREATE INDEX source_digest ON source_files(sha256);

-- Write final source receipts directly. REPLACE must not bypass immutability.
CREATE TRIGGER source_no_replace BEFORE INSERT ON source_files
WHEN EXISTS (SELECT 1 FROM source_files WHERE source_file_id=NEW.source_file_id)
BEGIN SELECT RAISE(ABORT,'duplicate source'); END;
CREATE TRIGGER source_no_update BEFORE UPDATE ON source_files
BEGIN SELECT RAISE(ABORT,'immutable source'); END;
CREATE TRIGGER source_no_delete BEFORE DELETE ON source_files
BEGIN SELECT RAISE(ABORT,'immutable source'); END;

CREATE TABLE audit_chain (
  seq INTEGER PRIMARY KEY CHECK(seq>0),
  utc_ms INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  details TEXT NOT NULL CHECK(json_valid(details) AND json_type(details)='object'),
  prev_hash TEXT NOT NULL CHECK(length(prev_hash)=64 AND prev_hash NOT GLOB '*[^0-9a-f]*'),
  entry_hash TEXT NOT NULL CHECK(length(entry_hash)=64 AND entry_hash NOT GLOB '*[^0-9a-f]*')
) STRICT;
CREATE TRIGGER audit_link BEFORE INSERT ON audit_chain
WHEN NEW.seq<>coalesce((SELECT max(seq) FROM audit_chain),0)+1
  OR NEW.prev_hash<>coalesce((SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1),printf('%064d',0))
BEGIN SELECT RAISE(ABORT,'invalid audit link'); END;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_chain
BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_chain
BEGIN SELECT RAISE(ABORT,'append only'); END;
PRAGMA user_version=2;
COMMIT;
