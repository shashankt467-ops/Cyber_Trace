"""CyberTrace Phase 1. Start with uvicorn backend.app.main:app --host 127.0.0.1."""
import json
import os
import re
import secrets
import sqlite3
from pathlib import Path
from uuid import UUID, uuid4, uuid5

import duckdb
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .custody import (Case, append, check, digest, ensure_integrity, head, now,
                      sealed, sha, sources)
from . import correlate, events, gaps, graph, report
from .ingest import records
from .normalize import normalize

LIMIT = 128 * 1024 * 1024


class Seal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_file_ids: list[UUID] = Field(min_length=1)


class Verify(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bundle_sha256: str | None = Field(None, pattern="^[a-f0-9]{64}$")


def clean(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", "", value)[:512]


def stage(case, db, created, actor, source_id, upload, data, origin, method, zone, hint):
    name = clean(upload.filename or "unknown")
    acquired = now()
    parsers = set()
    sample_ids = []
    ambiguous = 0
    namespace = UUID(source_id)

    def rows():
        nonlocal ambiguous
        for record in records(data, name):
            size = len(record.payload)
            eid = str(uuid5(namespace, f"{record.offset}:{size}"))
            if len(sample_ids) < 5:
                sample_ids.append(eid)
            parsers.add(record.parser)
            event = normalize(record, eid, source_id, zone, hint)
            ambiguous += int("AMBIGUOUS" in json.loads(event["metadata"])["flags"])
            yield dict(event, byte_offset=record.offset, byte_length=size,
                       ordinal=record.ordinal, locator_kind=record.kind,
                       sha256=sha(record.payload), recovered=0)

    part_hashes = events.write_parts(case, source_id, rows(), created)
    if not parsers:
        raise HTTPException(422, "NO_RECORDS")
    fallback = "generic_text" in parsers
    parser = next(iter(parsers)) if len(parsers) == 1 else "mixed"
    errors = []
    record_hash, count = events.record_digest(case, source_id, data, errors)
    ensure_integrity(errors)
    warnings = (["UNKNOWN_FORMAT"] if fallback else []) + (["TIME_AMBIGUOUS"] if ambiguous else [])
    details = dict(records=count, records_digest=record_hash, transfer_method=clean(method),
                   source_tz=zone, host_hint=hint, ambiguous=ambiguous, warnings=warnings)
    db.execute("INSERT INTO source_files VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (source_id, name, len(data), sha(data), acquired, actor, clean(origin),
                parser, "1", int(fallback), json.dumps(details)))
    source = dict(db.execute("SELECT * FROM source_files WHERE source_file_id=?", (source_id,)).fetchone())
    source["details"] = details
    append(db, actor, "ingest", {"source_file_id": source_id, "source_digest": digest(source),
                                 "sha256": source["sha256"], "parquet_sha256": part_hashes})
    return dict(source_file_id=source_id, parser=parser, fallback_used=fallback, records=count,
                ambiguous=ambiguous, warnings=warnings, sha256=source["sha256"],
                sample_event_ids=sample_ids, quarantined=0, recovery="disabled")


def create_app(root, token, actor="local-operator", trusted_checkpoint=None):
    case = Case(root)

    def authorize(request: Request):
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            raise HTTPException(403, "INVALID_ORIGIN")
        if not token or not secrets.compare_digest(request.headers.get("authorization", "").encode(),
                                                   f"Bearer {token}".encode()):
            raise HTTPException(401, "BEARER_REQUIRED")

    api = FastAPI(title="CyberTrace", version="1.0", dependencies=[Depends(authorize)],
                  docs_url=None, redoc_url=None, openapi_url=None)
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]"])

    @api.exception_handler(HTTPException)
    async def error(request, exc):
        return JSONResponse({"error": {"code": exc.detail}}, status_code=exc.status_code)

    @api.post("/ingest", status_code=201)
    def ingest(files: list[UploadFile] = File(alias="files[]"),
               origin: str = Form(min_length=1), transfer_method: str = Form(min_length=1),
               source_tz: str | None = Form(None), host_hint: str | None = Form(None),
               recover: bool = Form(False)):
        if recover:
            raise HTTPException(422, "RECOVERY_UNAVAILABLE")
        results = []
        total = 0
        try:
            with case.ingest_transaction() as (db, created):
                if sealed(db):
                    raise HTTPException(409, "ALREADY_SEALED")
                for upload in files:
                    data = upload.file.read(LIMIT + 1)
                    total += len(data)
                    if len(data) > LIMIT or total > 4 * LIMIT:
                        raise HTTPException(413, "UPLOAD_LIMIT")
                    sid = str(uuid4())
                    path = case.evidence(sid)
                    with path.open("xb") as out:
                        created.append((sid, "evidence"))
                        out.write(data)
                        out.flush()
                        os.fsync(out.fileno())
                    results.append(stage(case, db, created, actor, sid, upload, data,
                                         origin, transfer_method, source_tz, host_hint))
                checkpoint = head(db)
        except (ValueError, RecursionError, OverflowError):
            raise HTTPException(422, "INVALID_INPUT") from None
        return dict(files=results, fallback_used=any(r["fallback_used"] for r in results),
                    checkpoint=checkpoint)

    @api.post("/seal", status_code=201)
    def seal(request: Seal):
        with case.transaction(write=True) as db:
            if sealed(db):
                raise HTTPException(409, "ALREADY_SEALED")
            files = sources(db)
            if sorted(map(str, request.source_file_ids)) != [f["source_file_id"] for f in files]:
                raise HTTPException(409, "SOURCE_SET_MISMATCH")
            errors, hashes, _ = check(case, db)
            ensure_integrity(errors)
            manifest = dict(version=1, bundle_id=str(uuid4()), files=files)
            receipt = dict(manifest=manifest, bundle_sha256=digest(manifest),
                           records_sha256=digest(hashes))
            checkpoint = append(db, actor, "seal", receipt)
            return dict(**receipt, bundle_id=manifest["bundle_id"], checkpoint=checkpoint)

    @api.get("/manifest")
    def manifest():
        with case.transaction() as db:
            receipt = sealed(db)
            if not receipt:
                raise HTTPException(409, "NOT_SEALED")
            return {**receipt, "checkpoint": head(db)}

    def event_data(event_id):
        try:
            with case.transaction() as db, case.analytics(db) as analytics:
                obj = events.lookup(analytics, event_id)
                if not obj:
                    raise HTTPException(404, "UNKNOWN_EVENT")
                source = db.execute("SELECT original_name, sha256 FROM source_files WHERE source_file_id=?",
                                    (obj["source_file_id"],)).fetchone()
                obj.update(original_name=source["original_name"], source_sha256=source["sha256"])
                data = case.evidence(obj["source_file_id"]).read_bytes()
                start = obj["byte_offset"]
                raw = data[start:start + obj["byte_length"]]
                if (sha(data) != obj["source_sha256"] or sha(raw) != obj["sha256"]
                        or len(raw) != obj["byte_length"]):
                    raise HTTPException(409, "INTEGRITY_FAILURE")
                obj["metadata"] = json.loads(obj["metadata"])
                return obj, raw
        except (OSError, ValueError, duckdb.Error, sqlite3.Error, KeyError, TypeError):
            raise HTTPException(409, "INTEGRITY_FAILURE") from None

    @api.get("/events/{event_id}")
    def event(event_id: UUID):
        return event_data(event_id)[0]

    @api.get("/events/{event_id}/raw")
    def raw(event_id: UUID):
        obj, payload = event_data(event_id)
        return Response(payload, media_type="application/octet-stream", headers={
            "Content-Disposition": f'attachment; filename="{event_id}.bin"',
            "X-Content-SHA256": obj["sha256"], "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store"})

    @api.post("/verify")
    def verify(request: Verify = Verify()):
        try:
            with case.transaction(write=True) as db:
                receipt = sealed(db)
                if not receipt:
                    return dict(status="FAIL", integrity_ok=False, mismatches=["missing_seal"])
                errors, hashes, count = check(case, db, receipt)
                current = head(db)
                if request.bundle_sha256 and request.bundle_sha256 != receipt["bundle_sha256"]:
                    errors.append("bundle_sha256")
                checkpoint_status = "MISSING"
                if trusted_checkpoint:
                    expected = json.loads(Path(trusted_checkpoint).read_text(encoding="utf-8-sig"))
                    known = db.execute("SELECT entry_hash FROM audit_chain WHERE seq=?",
                                       (expected["seq"],)).fetchone()
                    if not known or expected["entry_hash"] != known[0]:
                        errors.append("checkpoint")
                        checkpoint_status = "MISMATCH"
                    else:
                        checkpoint_status = "MATCH" if expected == current else "PREFIX_ONLY"
                status = "FAIL" if errors else "PASS" if checkpoint_status == "MATCH" else "UNANCHORED"
                result = dict(status=status, integrity_ok=not errors, mismatches=errors,
                              checked_through=current, files=len(hashes), records=count,
                              checks=["sqlite", "schema", "manifest", "files", "records", "audit_chain"],
                              checkpoint_status=checkpoint_status)
                if not errors:
                    result["checkpoint"] = append(db, actor, "verify", {"status": status})
                return result
        except (sqlite3.Error, ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError):
            return dict(status="FAIL", integrity_ok=False, mismatches=["unreadable_case_or_checkpoint"])

    def resolve_case(db, case_id):
        cleaned = clean(case_id)
        allowed = {"default", case.root.name}
        receipt = sealed(db)
        if receipt:
            allowed.add(receipt["manifest"]["bundle_id"])
        if cleaned not in allowed:
            raise HTTPException(404, "UNKNOWN_CASE")
        return cleaned

    @api.get("/cases/{case_id}/gaps")
    def case_gaps(case_id: str, kind: str | None = None, host: str | None = None):
        try:
            with case.transaction() as db, case.analytics(db, materialize=True) as analytics:
                resolved = resolve_case(db, case_id)
                result = gaps.detect_gaps(analytics, kind=kind, host=host)
                return {"case_id": resolved, **result}
        except (OSError, ValueError, duckdb.Error, sqlite3.Error, KeyError, TypeError):
            raise HTTPException(409, "INTEGRITY_FAILURE") from None

    @api.get("/cases/{case_id}/correlations")
    def case_correlations(case_id: str, include_suppressed: bool = True,
                          rule_id: str | None = None, disposition: str | None = None):
        try:
            with case.transaction() as db, case.analytics(db, materialize=True) as analytics:
                resolved = resolve_case(db, case_id)
                result = correlate.run_correlations(
                    analytics,
                    include_suppressed=include_suppressed,
                    rule_id=rule_id,
                    disposition=disposition,
                )
                return {"case_id": resolved, **result}
        except (OSError, ValueError, duckdb.Error, sqlite3.Error, KeyError, TypeError):
            raise HTTPException(409, "INTEGRITY_FAILURE") from None

    @api.get("/cases/{case_id}/graph")
    def case_graph(case_id: str, include_suppressed: bool = False):
        try:
            with case.transaction() as db, case.analytics(db, materialize=True) as analytics:
                resolved = resolve_case(db, case_id)
                gap_result = gaps.detect_gaps(analytics)
                corr_result = correlate.run_correlations(analytics, include_suppressed=include_suppressed)
                result = graph.build_attack_graph(
                    analytics, corr_result, gap_result, include_suppressed=include_suppressed
                )
                return {"case_id": resolved, **result}
        except (OSError, ValueError, duckdb.Error, sqlite3.Error, KeyError, TypeError):
            raise HTTPException(409, "INTEGRITY_FAILURE") from None

    @api.get("/cases/{case_id}/report")
    def case_report(case_id: str, format: str = "json"):
        if format.lower() not in ("json", "md", "markdown", "csv"):
            raise HTTPException(422, "UNSUPPORTED_FORMAT")
        try:
            with case.transaction() as db, case.analytics(db, materialize=True) as analytics:
                resolved = resolve_case(db, case_id)
                receipt = sealed(db)
                current_head = head(db)
                src_count = db.execute("SELECT count(*) FROM source_files").fetchone()[0]
                total_raw_events = analytics.execute("SELECT count(*) FROM normalized_events").fetchone()[0]
                gap_result = gaps.detect_gaps(analytics)
                corr_result = correlate.run_correlations(analytics, include_suppressed=True)
                graph_result = graph.build_attack_graph(
                    analytics, corr_result, gap_result, include_suppressed=False
                )
                custody = {
                    "verification_status": "UNANCHORED" if receipt else "UNSEALED",
                    "integrity_ok": True,
                    "sealed": receipt is not None,
                    "bundle_sha256": receipt["bundle_sha256"] if receipt else None,
                    "audit_chain_head": current_head,
                    "source_file_count": src_count,
                }
                payload = report.build_report_payload(
                    case_id=resolved,
                    custody=custody,
                    total_raw_events=total_raw_events,
                    gap_result=gap_result,
                    corr_result=corr_result,
                    graph_result=graph_result,
                )
                body, media_type, filename, digest_hex = report.export_report(payload, format)
                return Response(
                    body,
                    media_type=media_type,
                    headers={
                        "Content-Disposition": f'attachment; filename="{filename}"',
                        "X-Content-SHA256": digest_hex,
                        "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "no-store",
                    },
                )
        except (OSError, ValueError, duckdb.Error, sqlite3.Error, KeyError, TypeError):
            raise HTTPException(409, "INTEGRITY_FAILURE") from None

    return api


app = create_app(os.getenv("CYBERTRACE_HOME", ".cybertrace"), os.getenv("CYBERTRACE_TOKEN"),
                 os.getenv("CYBERTRACE_ACTOR", "local-operator"), os.getenv("CYBERTRACE_CHECKPOINT"))
