"""Deterministic NetworkX Attack Graph engine over correlated findings, gaps, and OCSF events.

100% offline, deterministic, zero LLM/AI, zero mutations to Parquet or SQLite storage.
Returns a JSON-serializable {nodes, edges, summary} structure ready for React Flow / Cytoscape.js.
"""
from collections import defaultdict
from datetime import datetime, timezone
from uuid import UUID, uuid5

import networkx as nx

GRAPH_NAMESPACE = UUID("3a4d9f12-7b8e-4c61-9a25-0e1f8d3c5b42")


def _utc_iso(ms):
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()


def _edge_id(source, target, relation, event_id, sha256):
    return str(uuid5(GRAPH_NAMESPACE, f"{source}|{relation}|{target}|{event_id}|{sha256}"))


def _add_node(g, node_id, node_type, label, data):
    if node_id not in g:
        g.add_node(node_id, node_type=node_type, label=label, data=dict(data))


def _add_edge(g, source, target, relation, event_id, sha256, timestamp_ms=None, data=None):
    eid = _edge_id(source, target, relation, event_id, sha256)
    if g.has_edge(source, target, key=eid):
        return
    g.add_edge(
        source,
        target,
        key=eid,
        id=eid,
        source=source,
        target=target,
        relation=relation,
        label=relation,
        timestamp_ms=timestamp_ms,
        timestamp_utc=_utc_iso(timestamp_ms),
        event_id=event_id,
        sha256=sha256,
        data=dict(data or {}),
    )


def _fetch_event_details(db, event_ids):
    """Fetch minimal OCSF fields for referenced witness events via a single parameterized query."""
    if not event_ids:
        return {}
    sorted_ids = sorted(set(event_ids))
    rows = db.execute(
        """SELECT n.event_id, n.source_file_id, n.class_uid, n.activity_id, n.status_id,
                   n.time, n.host, n.actor_user, n.process_parent, n.process_entity_id,
                   n.file_hash_sha256,
                   json_extract_string(n.metadata, '$.target_user') AS target_user,
                   json_extract_string(n.metadata, '$.process_basename') AS process_basename,
                   coalesce(nullif(n.metadata->>'src_ip', ''), nullif(n.metadata->>'IpAddress', ''), nullif(n.metadata->>'SourceIp', '')) AS src_ip,
                   coalesce(nullif(n.metadata->>'dst_ip', ''), nullif(n.metadata->>'DestinationIp', '')) AS dst_ip,
                   coalesce(nullif(n.metadata->>'dst_port', ''), nullif(n.metadata->>'DestinationPort', '')) AS dst_port,
                   coalesce(nullif(n.metadata->>'path', ''), nullif(n.metadata->>'TargetFilename', '')) AS path,
                   json_extract_string(n.metadata, '$.operation') AS operation,
                   json_extract_string(n.metadata, '$.session') AS session_id,
                   r.sha256
            FROM normalized_events n
            JOIN raw_events r USING (event_id, source_file_id)
            WHERE n.event_id = ANY(?)""",
        [sorted_ids],
    ).fetchall()
    cols = [desc[0] for desc in db.description]
    return {row[0]: dict(zip(cols, row)) for row in rows}


def build_attack_graph(db, corr_result, gap_result, *, include_suppressed=False):
    """Build a deterministic NetworkX MultiDiGraph from findings, GAP_EVENTs, and OCSF events."""
    g = nx.MultiDiGraph()

    findings = corr_result.get("findings", [])
    if not include_suppressed:
        findings = [f for f in findings if f.get("disposition") == "ACTIVE"]
    gap_items = gap_result.get("gaps", [])

    # Collect all witness event IDs across active findings and gaps.
    witness_ids = set()
    for f in findings:
        for ref in f.get("evidence_refs", []):
            witness_ids.add(ref["event_id"])
    for gap in gap_items:
        for ref in gap.get("evidence_refs", []):
            witness_ids.add(ref["event_id"])

    event_map = _fetch_event_details(db, witness_ids)
    instances = defaultdict(set)
    for event_id, event in event_map.items():
        if event["class_uid"] == 1007:
            instances[(event["host"], event["process_entity_id"])].add(event_id)

    def process_node(host, entity, event_id):
        base = f"process:{host}:{entity}"
        if entity in (None, "", "unknown") or len(instances[host, entity]) > 1:
            return f"{base}:{event_id}"
        return base

    # 1. Populate graph from correlated findings.
    for f in findings:
        rule_id = f["rule_id"]
        params = f.get("parameters", {})
        host = params.get("host")
        refs = f.get("evidence_refs", [])
        host_nid = f"host:{host}" if host else None
        if host_nid:
            _add_node(g, host_nid, "Host", host, {"host": host})

        if rule_id in ("brute_force_then_success", "failed_logins_across_accounts"):
            for ref in refs:
                ev = event_map.get(ref["event_id"], {})
                target_user = ev.get("target_user") or params.get("target_user") or "unknown"
                user_nid = f"user:{target_user}"
                _add_node(g, user_nid, "User", target_user, {"account": target_user})
                t = ev.get("time")
                src_ip = ev.get("src_ip")
                is_success = ref.get("role") == "successful_login"
                rel = "AUTHENTICATED_AS" if is_success else "FAILED_LOGIN"
                meta = {"finding_id": f["finding_id"], "rule_id": rule_id, "role": ref.get("role")}
                if src_ip:
                    net_nid = f"network:{src_ip}"
                    _add_node(g, net_nid, "Network", src_ip, {"ip": src_ip, "direction": "inbound"})
                    _add_edge(g, net_nid, user_nid, rel, ref["event_id"], ref["sha256"], t, meta)
                if host_nid:
                    _add_edge(g, user_nid, host_nid, rel, ref["event_id"], ref["sha256"], t, meta)

        elif rule_id == "suspicious_powershell_chain":
            principal = params.get("principal") or "unknown"
            proc_eid = params.get("process_entity_id") or "unknown"
            proc_base = params.get("process_basename") or proc_eid
            user_nid = f"user:{principal}"
            launch = next(r["event_id"] for r in refs if r["role"] == "interpreter_launch")
            proc_nid = process_node(host, proc_eid, launch)
            _add_node(g, user_nid, "User", principal, {"account": principal})
            _add_node(g, proc_nid, "Process", proc_base, {
                "host": host, "process_entity_id": proc_eid, "process_basename": proc_base,
                "mitre": f.get("mitre", []),
            })
            for ref in refs:
                ev = event_map.get(ref["event_id"], {})
                t = ev.get("time")
                meta = {"finding_id": f["finding_id"], "rule_id": rule_id, "role": ref.get("role")}
                if ref.get("role") == "login_event" and host_nid:
                    _add_edge(g, user_nid, host_nid, "AUTHENTICATED_AS", ref["event_id"], ref["sha256"], t, meta)
                elif ref.get("role") == "interpreter_launch":
                    _add_edge(g, user_nid, proc_nid, "SPAWNED", ref["event_id"], ref["sha256"], t, meta)
                    if host_nid:
                        _add_edge(g, host_nid, proc_nid, "HOSTED_PROCESS", ref["event_id"], ref["sha256"], t, meta)

        elif rule_id == "process_file_modification":
            proc_eid = params.get("process_entity_id") or "unknown"
            proc_base = params.get("process_basename") or proc_eid
            path = params.get("path") or params.get("file_hash_sha256") or "unknown"
            writer = next(r["event_id"] for r in refs if r["role"] == "writer_process")
            proc_nid = process_node(host, proc_eid, writer)
            file_nid = f"file:{host}:{path}"
            _add_node(g, proc_nid, "Process", proc_base, {
                "host": host, "process_entity_id": proc_eid, "process_basename": proc_base,
            })
            _add_node(g, file_nid, "File", path, {
                "host": host, "path": path, "file_hash_sha256": params.get("file_hash_sha256"),
            })
            for ref in refs:
                ev = event_map.get(ref["event_id"], {})
                t = ev.get("time")
                meta = {"finding_id": f["finding_id"], "rule_id": rule_id, "role": ref.get("role")}
                if ref.get("role") == "file_event":
                    _add_edge(g, proc_nid, file_nid, "WROTE_FILE", ref["event_id"], ref["sha256"], t, meta)
                elif ref.get("role") == "staged_execution":
                    exec_eid = ev.get("process_entity_id") or params.get("executed_process_entity_id")
                    exec_base = ev.get("process_basename") or exec_eid
                    exec_nid = process_node(host, exec_eid, ref["event_id"])
                    _add_node(g, exec_nid, "Process", exec_base, {
                        "host": host, "process_entity_id": exec_eid, "process_basename": exec_base,
                        "file_hash_sha256": ev.get("file_hash_sha256"),
                    })
                    _add_edge(g, file_nid, exec_nid, "EXECUTED_ARTIFACT", ref["event_id"], ref["sha256"], t, meta)
                    parent_eid = ev.get("process_parent")
                    if parent_eid and len(instances[host, parent_eid]) == 1:
                        parent_nid = f"process:{host}:{parent_eid}"
                        if parent_nid in g:
                            _add_edge(g, parent_nid, exec_nid, "SPAWNED", ref["event_id"], ref["sha256"], t, meta)

        elif rule_id == "process_outbound_network":
            proc_eid = params.get("process_entity_id") or "unknown"
            proc_base = params.get("process_basename") or proc_eid
            dst_ip = params.get("dst_ip") or "unknown"
            dst_port = params.get("dst_port")
            net_label = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
            source = next(r["event_id"] for r in refs if r["role"] == "source_process")
            proc_nid = process_node(host, proc_eid, source)
            net_nid = f"network:{net_label}"
            _add_node(g, proc_nid, "Process", proc_base, {
                "host": host, "process_entity_id": proc_eid, "process_basename": proc_base,
            })
            _add_node(g, net_nid, "Network", net_label, {
                "ip": dst_ip, "port": dst_port, "direction": "outbound",
            })
            for ref in refs:
                if ref.get("role") == "network_connection":
                    ev = event_map.get(ref["event_id"], {})
                    t = ev.get("time")
                    meta = {"finding_id": f["finding_id"], "rule_id": rule_id, "role": ref.get("role")}
                    _add_edge(g, proc_nid, net_nid, "CONNECTED_OUTBOUND", ref["event_id"], ref["sha256"], t, meta)

    # 2. Populate GAP_EVENT blind-spot nodes and link them to affected hosts.
    for gap in gap_items:
        gap_nid = f"gap:{gap['gap_id']}"
        label = f"{gap['kind']} ({gap.get('channel') or 'unknown'})"
        _add_node(g, gap_nid, "GAP_EVENT", label, {
            "gap_id": gap["gap_id"],
            "kind": gap["kind"],
            "host": gap.get("host"),
            "channel": gap.get("channel"),
            "start_ms": gap.get("start_ms"),
            "end_ms": gap.get("end_ms"),
            "confidence": gap.get("confidence"),
            "explanation": gap.get("explanation"),
            "details": gap.get("details"),
        })
        host = gap.get("host")
        if host:
            host_nid = f"host:{host}"
            _add_node(g, host_nid, "Host", host, {"host": host})
            for ref in gap.get("evidence_refs", []):
                ev = event_map.get(ref["event_id"], {})
                t = ev.get("time")
                _add_edge(
                    g, gap_nid, host_nid, "LOG_GAP_AT",
                    ref["event_id"], ref["sha256"], t,
                    {"gap_id": gap["gap_id"], "gap_kind": gap["kind"], "role": ref.get("role")},
                )

    # Deterministic JSON-serializable serialization.
    nodes = [
        {
            "id": nid,
            "type": attrs["node_type"],
            "label": attrs["label"],
            "data": attrs["data"],
        }
        for nid, attrs in g.nodes(data=True)
    ]
    nodes.sort(key=lambda n: (n["type"], n["id"]))

    edges = [
        {
            "id": attrs["id"],
            "source": attrs["source"],
            "target": attrs["target"],
            "relation": attrs["relation"],
            "label": attrs["label"],
            "timestamp_ms": attrs["timestamp_ms"],
            "timestamp_utc": attrs["timestamp_utc"],
            "event_id": attrs["event_id"],
            "sha256": attrs["sha256"],
            "data": attrs["data"],
        }
        for _, _, _, attrs in g.edges(keys=True, data=True)
    ]
    edges.sort(key=lambda e: (
        e["timestamp_ms"] is None,
        e["timestamp_ms"] or 0,
        e["relation"],
        e["source"],
        e["target"],
        e["event_id"],
        e["id"],
    ))

    nodes_by_type = {}
    for n in nodes:
        nodes_by_type[n["type"]] = nodes_by_type.get(n["type"], 0) + 1
    edges_by_relation = {}
    for e in edges:
        edges_by_relation[e["relation"]] = edges_by_relation.get(e["relation"], 0) + 1

    num_nodes = g.number_of_nodes()
    if num_nodes > 0:
        components = list(nx.weakly_connected_components(g))
        num_components = len(components)
        largest_component = max(len(c) for c in components)
        is_weakly_connected = num_components == 1
    else:
        num_components = 0
        largest_component = 0
        is_weakly_connected = False

    return {
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "node_count": num_nodes,
            "edge_count": g.number_of_edges(),
            "nodes_by_type": dict(sorted(nodes_by_type.items())),
            "edges_by_relation": dict(sorted(edges_by_relation.items())),
            "connected_components": num_components,
            "is_weakly_connected": is_weakly_connected,
            "largest_component_size": largest_component,
        },
    }
