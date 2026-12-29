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

CREATE TABLE raw_events (
  event_id TEXT PRIMARY KEY,
  source_file_id TEXT NOT NULL REFERENCES source_files,
  byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
  byte_length INTEGER NOT NULL CHECK(byte_length>0),
  ordinal INTEGER NOT NULL CHECK(ordinal>=1),
  locator_kind TEXT NOT NULL CHECK(locator_kind IN ('line','record')),
  payload BLOB NOT NULL CHECK(length(payload)=byte_length),
  sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  recovered INTEGER NOT NULL DEFAULT 0 CHECK(recovered IN (0,1)),
  UNIQUE(source_file_id,byte_offset,byte_length),
  UNIQUE(event_id,source_file_id)
) STRICT;
CREATE TRIGGER raw_bounds BEFORE INSERT ON raw_events
WHEN NEW.byte_length > (SELECT byte_size FROM source_files WHERE source_file_id=NEW.source_file_id)-NEW.byte_offset
BEGIN SELECT RAISE(ABORT,'record outside source'); END;

CREATE TABLE normalized_events (
  event_id TEXT PRIMARY KEY,
  source_file_id TEXT NOT NULL,
  category_uid INTEGER NOT NULL CHECK(category_uid>=0),
  class_uid INTEGER NOT NULL CHECK(class_uid>=0 AND class_uid/1000=category_uid),
  activity_id INTEGER NOT NULL CHECK(activity_id BETWEEN 0 AND 99),
  type_uid INTEGER NOT NULL CHECK(type_uid=class_uid*100+activity_id),
  status_id INTEGER NOT NULL CHECK(status_id IN (0,1,2,99)),
  time INTEGER,
  raw_ts_string TEXT,
  source_tz TEXT,
  host TEXT,
  actor_user TEXT,
  process_parent TEXT,
  process_entity_id TEXT,
  file_hash_sha256 TEXT CHECK(length(file_hash_sha256)=64 AND file_hash_sha256 NOT GLOB '*[^0-9a-f]*'),
  network_community_id TEXT,
  metadata TEXT NOT NULL CHECK(json_valid(metadata) AND json_type(metadata)='object'),
  FOREIGN KEY(event_id,source_file_id) REFERENCES raw_events(event_id,source_file_id)
) STRICT;
CREATE INDEX timeline ON normalized_events(time,event_id);
CREATE INDEX by_source ON normalized_events(source_file_id,time);
CREATE INDEX by_class ON normalized_events(category_uid,class_uid,activity_id,time);
CREATE INDEX by_type ON normalized_events(type_uid,status_id,time);
CREATE INDEX by_clock ON normalized_events(host,source_tz,raw_ts_string);
CREATE INDEX by_actor ON normalized_events(host,actor_user,time);
CREATE INDEX by_process ON normalized_events(process_entity_id,time) WHERE process_entity_id IS NOT NULL;
CREATE INDEX by_parent ON normalized_events(process_parent,time) WHERE process_parent IS NOT NULL;
CREATE INDEX by_file ON normalized_events(file_hash_sha256,time) WHERE file_hash_sha256 IS NOT NULL;
CREATE INDEX by_flow ON normalized_events(network_community_id,time) WHERE network_community_id IS NOT NULL;

CREATE TABLE analysis_runs (
  run_id TEXT PRIMARY KEY,
  bundle_sha256 TEXT NOT NULL CHECK(length(bundle_sha256)=64 AND bundle_sha256 NOT GLOB '*[^0-9a-f]*'),
  config TEXT NOT NULL CHECK(json_valid(config) AND json_type(config)='object'),
  created_utc_ms INTEGER NOT NULL
) STRICT;

-- Deferred composite keys require a real citation belonging to THIS node on commit.
CREATE TABLE gap_events (
  gap_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES analysis_runs,
  node_type TEXT NOT NULL DEFAULT 'GAP_EVENT' CHECK(node_type='GAP_EVENT'),
  kind TEXT NOT NULL,
  host TEXT,
  start_ms INTEGER,
  end_ms INTEGER,
  confidence TEXT NOT NULL CHECK(confidence IN ('low','medium','high')),
  details TEXT NOT NULL CHECK(json_valid(details) AND json_type(details)='object'),
  first_ref TEXT NOT NULL,
  CHECK(start_ms IS NULL OR end_ms IS NULL OR start_ms<=end_ms),
  UNIQUE(gap_id,run_id),
  FOREIGN KEY(first_ref,gap_id) REFERENCES evidence_refs(ref_id,gap_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX gaps_time ON gap_events(run_id,host,start_ms);

CREATE TABLE findings (
  finding_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES analysis_runs,
  rule_id TEXT NOT NULL,
  claim_key TEXT NOT NULL CHECK(length(trim(claim_key))>0),
  disposition TEXT NOT NULL CHECK(disposition IN ('ACTIVE','SUPPRESSED','REVIEW')),
  reason TEXT,
  gap_id TEXT,
  details TEXT NOT NULL CHECK(json_valid(details) AND json_type(details)='object'),
  first_ref TEXT NOT NULL,
  CHECK(disposition!='SUPPRESSED' OR coalesce(length(trim(reason)),0)>0),
  FOREIGN KEY(gap_id,run_id) REFERENCES gap_events(gap_id,run_id),
  FOREIGN KEY(first_ref,finding_id) REFERENCES evidence_refs(ref_id,finding_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX finding_filter ON findings(run_id,disposition,rule_id);

CREATE TABLE evidence_refs (
  ref_id TEXT PRIMARY KEY,
  finding_id TEXT REFERENCES findings,
  gap_id TEXT REFERENCES gap_events,
  event_id TEXT NOT NULL REFERENCES normalized_events,
  verified_sha256 TEXT NOT NULL,
  verified_utc_ms INTEGER NOT NULL,
  role TEXT NOT NULL CHECK(length(role)>0),
  CHECK((finding_id IS NULL)<>(gap_id IS NULL)),
  UNIQUE(ref_id,finding_id),
  UNIQUE(ref_id,gap_id),
  UNIQUE(finding_id,event_id,role),
  UNIQUE(gap_id,event_id,role)
) STRICT;
CREATE INDEX refs_event ON evidence_refs(event_id);
CREATE TRIGGER refs_digest BEFORE INSERT ON evidence_refs
WHEN NOT EXISTS (SELECT 1 FROM raw_events WHERE event_id=NEW.event_id AND sha256=NEW.verified_sha256)
BEGIN SELECT RAISE(ABORT,'unverified digest'); END;
CREATE TRIGGER refs_fixed BEFORE UPDATE ON evidence_refs
BEGIN SELECT RAISE(ABORT,'immutable reference'); END;
CREATE TRIGGER refs_keep BEFORE DELETE ON evidence_refs
BEGIN SELECT RAISE(ABORT,'immutable reference'); END;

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
PRAGMA user_version=1;
COMMIT;
