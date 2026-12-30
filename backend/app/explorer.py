"""Read-only log hunting. Novelty is a review hint, never a report finding."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from . import triage


MIN_HISTORY = 20
BINS = 32


class Search(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    text: str = Field("", max_length=256)
    host: str = Field("", max_length=256)
    account: str | None = Field(None, min_length=1, max_length=256)
    behavior: triage.Behavior | None = None
    code: str = Field("", max_length=64)
    class_uid: Literal[3002, 1007, 1001, 4001, 0] | None = None
    from_ms: int | None = Field(None, ge=-62135596800000, le=253402300799999)
    to_ms: int | None = Field(None, ge=-62135596800000, le=253402300799999)
    review_only: bool = False
    offset: int = Field(0, ge=0, le=2147483647)
    limit: int = Field(50, ge=1, le=100)


# Keep projections separate from immutable normalized records. Windows and Sysmon
# exports use different names for addresses and paths than the synthetic inputs.
PROJECTION = """
    CREATE TEMP VIEW projected AS
    SELECT n.*,
        coalesce(metadata->>'EventID', metadata->>'event_code', metadata->>'event_id') AS code,
        coalesce(metadata->>'target_user', actor_user) AS account,
        coalesce(metadata->>'src_ip', metadata->>'IpAddress', metadata->>'SourceIp') AS src,
        coalesce(metadata->>'dst_ip', metadata->>'DestinationIp') AS dst,
        coalesce(metadata->>'path', metadata->>'TargetFilename') AS file_path,
        metadata->>'process_basename' AS program,
        metadata->>'parser' AS parser
    FROM classified n
"""

# Score against the entire case BEFORE applying display filters. RANK excludes
# simultaneous observations from prior history. One lead per new value, with
# deterministic tie-breaking only for selecting a representative record.
REVIEW = r"""
    CREATE TEMP TABLE review AS
    WITH features AS (
        SELECT event_id, time, class_uid,
            CASE WHEN class_uid=3002 THEN account ELSE '' END AS scope,
            CASE class_uid
                WHEN 3002 THEN CASE WHEN status_id=1 THEN src END
                WHEN 1007 THEN program
                WHEN 4001 THEN dst
                WHEN 1001 THEN regexp_extract(file_path, '\.([a-zA-Z0-9]{1,16})$', 1)
            END AS observed
        FROM projected
        WHERE time IS NOT NULL
          AND NOT json_contains(metadata->'flags', '"AMBIGUOUS"')
          AND NOT json_contains(metadata->'flags', '"ORDER_UNCERTAIN"')
    ), ranked AS (
        SELECT event_id, observed,
            rank() OVER (PARTITION BY class_uid, scope ORDER BY time) - 1 AS prior_count,
            row_number() OVER (
                PARTITION BY class_uid, scope, lower(observed) ORDER BY time, event_id
            ) AS occurrence
        FROM features
        WHERE scope IS NOT NULL AND trim(observed) NOT IN ('', '-', '::', '0.0.0.0')
          AND length(observed) <= 256
    )
    SELECT event_id, observed, prior_count FROM ranked
    WHERE occurrence=1 AND prior_count >= ?
"""


def search(db, query):
    triage.classify(db)
    db.execute(PROJECTION)
    db.execute(REVIEW, [MIN_HISTORY])
    clauses, params = [], []
    for condition, value in (
        ("p.time >= ?", query.from_ms), ("p.time < ?", query.to_ms),
        ("p.class_uid = ?", query.class_uid), ("p.code = ?", query.code or None),
        ("lower(p.host) = lower(?)", query.host or None),
        ("p.behavior = ?", query.behavior), ("p.subject = ?", query.account),
        ("""contains(lower(concat_ws(chr(31), p.event_id, p.source_file_id, p.host,
            p.actor_user, p.account, p.process_entity_id, p.process_parent, p.file_hash_sha256,
            p.network_community_id, p.file_path, p.raw_ts_string, p.metadata, r.sha256)), lower(?))""",
         query.text or None),
    ):
        if value is not None:
            clauses.append(condition)
            params.append(value)
    where = " AND ".join(clauses) or "TRUE"
    # Only fixed clauses enter SQL. The temporary result holds small display
    # fields, never raw payloads or unbounded metadata.
    db.execute("""
        CREATE TEMP TABLE hits AS
        SELECT p.event_id, p.source_file_id, p.time, p.class_uid, p.code[:64] AS code,
            p.host[:256] AS host, p.account[:256] AS account, p.parser,
            coalesce(CASE p.class_uid
                WHEN 3002 THEN concat_ws(' · ', CASE p.status_id WHEN 1 THEN 'Success'
                    WHEN 2 THEN 'Failure' ELSE 'Login' END, p.src)
                WHEN 1007 THEN p.program
                WHEN 1001 THEN p.file_path
                WHEN 4001 THEN concat_ws(' → ', p.src, p.dst)
            END, p.metadata->>'message', p.metadata->>'provider', p.parser)[:256] AS activity,
            v.observed, v.prior_count, r.sha256, r.ordinal, r.byte_offset, r.byte_length, r.locator_kind
        FROM projected p JOIN raw_events r USING (event_id, source_file_id)
        LEFT JOIN review v ON p.event_id = v.event_id
        WHERE """ + where, params)
    total, leads = db.execute("SELECT count(*), count(observed) FROM hits").fetchone()
    start, end, timed = db.execute(
        "SELECT min(time), max(time), count(time) FROM hits WHERE NOT ? OR observed IS NOT NULL",
        [query.review_only],
    ).fetchone()
    counts = [0] * BINS
    if timed:
        width = (end - start) // BINS + 1
        for index, n in db.execute(
            "SELECT (time - ?) // ? AS bucket, count(*) FROM hits WHERE NOT ? OR observed IS NOT NULL"
            " GROUP BY bucket HAVING bucket IS NOT NULL", [start, width, query.review_only]
        ).fetchall():
            counts[index] = n
    rows = db.execute("SELECT * FROM hits WHERE NOT ? OR observed IS NOT NULL"
                      " ORDER BY time DESC NULLS LAST, event_id LIMIT ? OFFSET ?",
                      [query.review_only, query.limit, query.offset]).fetchall()
    names = [d[0] for d in db.description]
    return dict(total=total, review_count=leads, min_history=MIN_HISTORY,
                histogram=dict(start=start, end=end, counts=counts, timed=timed),
                rows=[dict(zip(names, row, strict=True)) for row in rows])
