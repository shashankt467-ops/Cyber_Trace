"""Read-only calibration of two stable clock segments. Never rewrite evidence."""
from statistics import median

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Alignment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    host: str = Field(min_length=1, max_length=256)
    reference_host: str = Field(min_length=1, max_length=256)
    from_ms: int = Field(ge=-62135596800000, le=253402300799999)
    to_ms: int = Field(ge=-62135596800000, le=253402300799999)
    offset_ms: int | None = Field(None, ge=-86400000, le=86400000)
    uncertainty_ms: int = Field(ge=0, le=86400000)
    tolerance_ms: int = Field(250, ge=0, le=60000)
    limit: int = Field(100, ge=1, le=500)
    offset: int = Field(0, ge=0, le=2147483647)

    @model_validator(mode="after")
    def validate_segment(self):
        if self.host == self.reference_host or self.from_ms >= self.to_ms:
            raise ValueError("invalid comparison")
        return self


def compare(db, query):
    # Caller specifies a half-open interval on the original clocks. A single
    # offset must never be extrapolated across a known clock or boot boundary.
    hosts = [query.host, query.reference_host]
    db.execute("""
        CREATE TEMP TABLE segment AS
        SELECT n.event_id, n.source_file_id, host, time, raw_ts_string, source_tz,
               metadata->>'boot_id' AS boot, nullif(trim(metadata->>'request_id'),'') AS request_id,
               metadata->>'clock_change' AS jump, metadata->>'time_conflict' AS conflict,
               metadata->>'EventID' AS code, r.sha256
        FROM detection_events n JOIN raw_events r USING(event_id,source_file_id)
        WHERE host IN (?,?) AND time >= ? AND time < ?
    """, [*hosts, query.from_ms, query.to_ms])
    summary = db.execute("""
        SELECT host, count(DISTINCT boot), count(jump), count(conflict),
               count(*) FILTER (WHERE code='4608') FROM segment GROUP BY host
    """).fetchall()
    if len(summary) != 2 or any(boots > 1 or jumps or conflicts or starts
                               for _, boots, jumps, conflicts, starts in summary):
        raise HTTPException(422, "REQUIRE_STABLE_CLOCK_SEGMENTS")
    offset = query.offset_ms
    residual = 0
    anchors = []
    if offset is None:
        pairs = db.execute("""
            WITH observations AS (
                SELECT host,request_id,min(event_id) AS event_id,min(sha256) AS sha256,
                       min(time) AS time,count(*) AS uses
                FROM segment WHERE request_id IS NOT NULL GROUP BY host,request_id
            )
            SELECT a.event_id,a.sha256,b.event_id,b.sha256,b.time-a.time,a.uses,b.uses
            FROM observations a JOIN observations b USING(request_id)
            WHERE a.host=? AND b.host=?
            ORDER BY a.event_id,b.event_id LIMIT 257
        """, hosts).fetchall()
        if not 3 <= len(pairs) <= 256 or any(a != 1 or b != 1 for *_, a, b in pairs):
            raise HTTPException(422, "REQUIRE_UNIQUE_ANCHORS")
        offset = round(median(row[4] for row in pairs))
        residual = max(abs(row[4]-offset) for row in pairs)
        if abs(offset) > 86400000 or residual > query.tolerance_ms:
            raise HTTPException(422, "INCONSISTENT_ANCHORS")
        anchors = [{"event_id": a, "sha256": sha, "reference_event_id": b,
                    "reference_sha256": ref_sha, "difference_ms": diff}
                   for a, sha, b, ref_sha, diff, _, _ in pairs]

    # Compute LAG before pagination. Ties remain uncertain regardless of ID sort.
    rows = db.execute("""
        WITH calibrated AS (
            SELECT * EXCLUDE (boot,request_id,jump,conflict,code),
                   time + IF(host=?, ?, 0) AS effective_ms,
                   ? + IF(host=?, ?, 0) AS bound_ms FROM segment
        ), ordered AS (
            SELECT *, effective_ms - lag(effective_ms) OVER timeline
                    <= bound_ms + lag(bound_ms) OVER timeline AS uncertain
            FROM calibrated WINDOW timeline AS (ORDER BY effective_ms, event_id)
        )
        SELECT * FROM ordered ORDER BY effective_ms,event_id LIMIT ? OFFSET ?
    """, [query.host, offset, query.uncertainty_ms, query.host, residual,
          query.limit, query.offset]).fetchall()
    columns = [d[0] for d in db.description]
    records = []
    for row in rows:
        record = dict(zip(columns, row, strict=True))
        record["flags"] = ["ORDER_UNCERTAIN"] if record.pop("uncertain") else []
        records.append(record)
    return dict(mode="manual" if query.offset_ms is not None else "paired_request_ids",
                review_only=True, offset_ms=offset, max_residual_ms=residual,
                anchors=anchors, records=records)
