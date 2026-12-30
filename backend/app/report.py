"""Deterministic offline evidence-locked report exporter (JSON, Markdown, CSV).

Implements OWASP CSV-injection neutralization per backend/API.md:
- Inspects original and NFKC-normalized values after stripping leading whitespace, BOM,
  and invisible Unicode format characters.
- Prefixes an ASCII apostrophe for leading = + - @, full-width equivalents, tab, CR, LF,
  NUL, or other ASCII control characters.
- Renders embedded control characters as visible escapes while preserving original evidence
  untouched in Parquet/SQLite.
- Quotes every CSV cell with CRLF line endings (RFC 4180).
"""
import csv
import hashlib
import io
import json
import re
import unicodedata

DANGEROUS_LEAD = ("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def content_digest(findings, gaps, edges):
    """Bind claim text and witnesses to the analysis before report assembly."""
    contents = json.dumps([findings, gaps, edges], sort_keys=True, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(contents).digest()


def sanitize_csv_cell(value):
    """Neutralize CSV formula injection (OWASP) and render control chars visibly."""
    if value is None:
        return ""
    text = str(value)

    def _is_dangerous(s):
        idx = 0
        while idx < len(s):
            ch = s[idx]
            if ch in ("\t", "\r", "\n", "\x00") or ord(ch) < 0x20:
                return True
            if ch == "\ufeff" or ch.isspace() or unicodedata.category(ch) == "Cf":
                idx += 1
                continue
            return ch in DANGEROUS_LEAD
        return False

    needs_prefix = _is_dangerous(text) or _is_dangerous(unicodedata.normalize("NFKC", text))

    # Render control characters as visible escapes.
    escaped_parts = []
    for ch in text:
        if ch == "\r":
            escaped_parts.append("\\r")
        elif ch == "\n":
            escaped_parts.append("\\n")
        elif ch == "\t":
            escaped_parts.append("\\t")
        elif ch == "\x00":
            escaped_parts.append("\\x00")
        elif ord(ch) < 0x20:
            escaped_parts.append(f"\\x{ord(ch):02x}")
        else:
            escaped_parts.append(ch)
    rendered = "".join(escaped_parts)

    if needs_prefix:
        return "'" + rendered
    return rendered


def build_report_payload(*, case_id, custody, total_raw_events, gap_result, corr_result, graph_result):
    """Assemble the canonical evidence-locked report object."""
    active_findings = [f for f in corr_result.get("findings", []) if f.get("disposition") == "ACTIVE"]
    return {
        "schema_version": "1.0",
        "case_id": case_id,
        "custody": {
            "verification_status": custody["verification_status"],
            "integrity_ok": custody["integrity_ok"],
            "sealed": custody["sealed"],
            "bundle_sha256": custody.get("bundle_sha256"),
            "audit_chain_head": custody["audit_chain_head"],
            "total_raw_events": total_raw_events,
            "source_file_count": custody["source_file_count"],
        },
        "summary": {
            "total_raw_events": total_raw_events,
            "active_findings": len(active_findings),
            "suppressed_findings": corr_result["summary"]["suppressed_count"],
            "gap_events": gap_result["summary"]["total"],
            "benign_restarts_suppressed": len(gap_result["diagnostics"]["benign_restarts"]),
            "graph_nodes": graph_result["summary"]["node_count"],
            "graph_edges": graph_result["summary"]["edge_count"],
        },
        "findings": active_findings,
        "gaps": gap_result.get("gaps", []),
        "attack_graph": {
            "summary": graph_result["summary"],
            "edges": graph_result["edges"],
        },
    }


def _render_json(payload):
    body = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return body, "application/json; charset=utf-8", f"{payload['case_id']}-report.json"


def _literal(value):
    """Inline code with visible escapes for control, markup and table delimiters."""
    text = "".join(f"\\u{ord(c):04x}" if c in "\x60|<>" or
                   unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c
                   for c in str(value))
    text = re.sub("file:", lambda m: m[0][:-1] + "\\x3a", text, flags=re.I)
    return "\x60" + text + "\x60"


def _render_markdown(payload):
    c = payload["custody"]
    s = payload["summary"]
    head = c["audit_chain_head"]
    lines = [
        f"# CyberTrace Investigation Report — {_literal(payload['case_id'])}",
        "",
        "## Custody & Integrity Summary",
        "",
        f"- **Verification Status:** `{c['verification_status']}`",
        f"- **Integrity OK:** `{c['integrity_ok']}`",
        f"- **Sealed:** `{c['sealed']}`",
        f"- **Bundle SHA-256:** `{c['bundle_sha256'] or 'UNSEALED'}`",
        f"- **Audit Chain Head:** seq `{head['seq']}`, hash `{head['entry_hash']}`",
        f"- **Source Files:** `{c['source_file_count']}`",
        f"- **Total Raw Events:** `{c['total_raw_events']}`",
        f"- **Active Findings:** `{s['active_findings']}` (Suppressed: `{s['suppressed_findings']}`)",
        f"- **GAP_EVENT Blind Spots:** `{s['gap_events']}` (Benign Restarts Suppressed: `{s['benign_restarts_suppressed']}`)",
        f"- **Attack Graph:** `{s['graph_nodes']}` nodes, `{s['graph_edges']}` edges",
        "",
        "## Active Correlated Findings",
        "",
    ]

    if not payload["findings"]:
        lines.append("_No active findings._")
    else:
        for f in payload["findings"]:
            mitre = ", ".join(f["mitre"]) if f.get("mitre") else "N/A"
            lines.extend([
                f"### [{f['level'].upper()}] {f['title']} (`{f['rule_id']}`)",
                "",
                f"- **Finding ID:** `{f['finding_id']}`",
                f"- **Claim Key:** `{f['claim_key']}`",
                f"- **MITRE ATT&CK:** {mitre}",
                f"- **Summary:** {_literal(f['summary'])}",
                "- **Evidence Citations:**",
            ])
            for ref in f["evidence_refs"]:
                lines.append(f"  - `{ref['role']}`: event_id=`{ref['event_id']}` sha256=`{ref['sha256']}`")
            lines.append("")

    lines.extend(["## Forensic Gaps (`GAP_EVENT`)", ""])
    if not payload["gaps"]:
        lines.append("_No forensic gaps detected._")
    else:
        for g in payload["gaps"]:
            lines.extend([
                f"### {g['kind']} — host={_literal(g.get('host') or 'unknown')} channel={_literal(g.get('channel') or 'unknown')}",
                "",
                f"- **Gap ID:** `{g['gap_id']}`",
                f"- **Confidence:** `{g['confidence']}`",
                f"- **Explanation:** {_literal(g['explanation'])}",
                "- **Evidence Citations:**",
            ])
            for ref in g["evidence_refs"]:
                lines.append(f"  - `{ref['role']}`: event_id=`{ref['event_id']}` sha256=`{ref['sha256']}`")
            lines.append("")

    lines.extend(["## Attack Chain Edges", ""])
    edges = payload["attack_graph"]["edges"]
    if not edges:
        lines.append("_No attack-chain edges._")
    else:
        lines.extend([
            "| Timestamp (UTC) | Source | Relation | Target | Event ID | SHA-256 |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for e in edges:
            lines.append(
                f"| `{e['timestamp_utc'] or 'N/A'}` | {_literal(e['source'])} | `{e['relation']}` | "
                f"{_literal(e['target'])} | `{e['event_id']}` | `{e['sha256']}` |"
            )
        lines.append("")

    body = "\n".join(lines).encode("utf-8")
    return body, "text/markdown; charset=utf-8", f"{payload['case_id']}-report.md"


def _render_csv(payload):
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    headers = [
        "record_type",
        "id",
        "rule_or_kind",
        "severity_or_confidence",
        "host",
        "timestamp_utc",
        "summary",
        "role",
        "event_id",
        "sha256",
        "verification_status",
        "total_raw_events",
    ]
    writer.writerow([sanitize_csv_cell(h) for h in headers])

    c = payload["custody"]
    v_status = c["verification_status"]
    total_events = c["total_raw_events"]

    # Custody header row.
    writer.writerow([sanitize_csv_cell(x) for x in [
        "CUSTODY",
        payload["case_id"],
        "BUNDLE_VERIFICATION",
        "OK" if c["integrity_ok"] else "FAIL",
        "",
        "",
        f"sealed={c['sealed']}; audit_seq={c['audit_chain_head']['seq']}; bundle_sha256={c['bundle_sha256'] or 'UNSEALED'}",
        "audit_chain_head",
        c["audit_chain_head"]["entry_hash"],
        c["bundle_sha256"] or "",
        v_status,
        total_events,
    ]])

    for f in payload["findings"]:
        host = f.get("parameters", {}).get("host", "")
        for ref in f["evidence_refs"]:
            writer.writerow([sanitize_csv_cell(x) for x in [
                "FINDING",
                f["finding_id"],
                f["rule_id"],
                f["level"],
                host,
                f.get("first_seen_ms") if f.get("first_seen_ms") is not None else "",
                f["summary"],
                ref.get("role", ""),
                ref["event_id"],
                ref["sha256"],
                v_status,
                total_events,
            ]])

    for g in payload["gaps"]:
        for ref in g["evidence_refs"]:
            writer.writerow([sanitize_csv_cell(x) for x in [
                "GAP_EVENT",
                g["gap_id"],
                g["kind"],
                g["confidence"],
                g.get("host") or "",
                g.get("start_ms") if g.get("start_ms") is not None else "",
                g["explanation"],
                ref.get("role", ""),
                ref["event_id"],
                ref["sha256"],
                v_status,
                total_events,
            ]])

    for e in payload["attack_graph"]["edges"]:
        writer.writerow([sanitize_csv_cell(x) for x in [
            "GRAPH_EDGE",
            e["id"],
            e["relation"],
            "",
            "",
            e.get("timestamp_utc") or "",
            f"{e['source']} -> {e['target']}",
            e.get("data", {}).get("role", ""),
            e["event_id"],
            e["sha256"],
            v_status,
            total_events,
        ]])

    body = buf.getvalue().encode("utf-8")
    return body, "text/csv; charset=utf-8", f"{payload['case_id']}-report.csv"


def export_report(payload, fmt="json"):
    """Render payload in `json`, `md`, or `csv`. Returns (bytes, media_type, filename, sha256)."""
    fmt_l = (fmt or "json").lower()
    if fmt_l == "json":
        body, media_type, filename = _render_json(payload)
    elif fmt_l in ("md", "markdown"):
        body, media_type, filename = _render_markdown(payload)
    elif fmt_l == "csv":
        body, media_type, filename = _render_csv(payload)
    else:
        raise ValueError(f"unsupported report format: {fmt}")
    filename = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    return body, media_type, filename, hashlib.sha256(body).hexdigest()
