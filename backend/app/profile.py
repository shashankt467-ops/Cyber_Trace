"""Bounded local PS2 Sigma profile. No operator-supplied SQL or executable expressions."""
import hashlib
from pathlib import Path
import re

import yaml


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value) or any(type(key) is not str for key in result):
            raise ValueError("duplicate or non-string rule key")
        return result


BASE = {
    "login_ok": {"class_uid": 3002, "activity_id": 1, "status_id": 1},
    "login_fail": {"class_uid": 3002, "activity_id": 1, "status_id": 2},
    "interpreter_start": {"class_uid": 1007, "activity_id": 1},
}
SHAPES = {
    "failed_burst": ("event_count", ["login_fail"], ["host", "target_user"]),
    "account_spray": ("value_count", ["login_fail"], ["host", "src_ip"]),
    "login_shell": ("temporal", ["login_ok", "interpreter_start"], ["host", "principal"]),
    "burst_then_success": ("temporal_ordered", ["failed_burst", "login_ok"], ["host", "target_user"]),
}
ALIASES = {"principal": {"login_ok": "target_user", "interpreter_start": "actor_user"}}


def require(condition):
    if not condition:
        raise ValueError("unsupported PS2 rule structure")


def load_profile(data):
    require(0 < len(data) <= 65536)
    depth = 0
    try:
        for i, event in enumerate(yaml.parse(data, Loader=Loader)):
            require(i < 1024 and not getattr(event, "anchor", None) and not getattr(event, "tag", None))
            if isinstance(event, yaml.events.CollectionStartEvent):
                depth += 1
                require(depth <= 10)
            elif isinstance(event, yaml.events.CollectionEndEvent):
                depth -= 1
        docs = list(yaml.load_all(data, Loader=Loader))
    except yaml.YAMLError as exc:
        raise ValueError("invalid Sigma YAML") from exc
    require(len(docs) == len(BASE) + len(SHAPES))
    profile = {}
    for doc in docs:
        require(isinstance(doc, dict) and isinstance(doc.get("title"), str) and doc["title"].strip())
        name = doc.get("name")
        require(type(name) is str and name not in profile)
        if name in BASE:
            require(set(doc) == {"name", "title", "logsource", "detection"})
            require(doc["logsource"] == {"product": "cybertrace"})
            det = doc["detection"]
            require(isinstance(det, dict) and set(det) == {"selection", "condition"}
                    and det["condition"] == "selection" and isinstance(det["selection"], dict))
            fields = det["selection"].copy()
            if name == "interpreter_start":
                names = fields.pop("process_basename", None)
                require(isinstance(names, list) and 1 <= len(names) <= 64 and all(
                    type(v) is str and re.fullmatch(r"[a-z0-9_.+-]{1,128}", v) for v in names))
            require(fields == BASE[name] and all(type(v) is int for v in fields.values()))
            profile[name] = det["selection"]
            continue
        require(name in SHAPES and set(doc) == {"title", "name", "correlation", "status", "level"})
        require(doc["status"] in ("test", "stable") and doc["level"] in ("low", "medium", "high", "critical"))
        kind, inputs, groups = SHAPES[name]
        spec = doc["correlation"]
        require(isinstance(spec, dict) and spec.get("type") == kind
                and spec.get("rules") == inputs and spec.get("group-by") == groups)
        keys = {"type", "rules", "group-by", "timespan"}
        if name == "login_shell":
            keys.add("aliases")
            require(spec.get("aliases") == ALIASES)
        if kind in ("event_count", "value_count"):
            keys.add("condition")
            cond = spec.get("condition")
            require(isinstance(cond, dict) and type(cond.get("gte")) is int and 2 <= cond["gte"] <= 10000)
            require(cond == ({"gte": cond["gte"]} if kind == "event_count" else
                             {"gte": cond["gte"], "field": "target_user"}))
        require(set(spec) == keys)
        span = re.fullmatch(r"([1-9]\d{0,4})([smhd])", str(spec["timespan"]))
        require(span)
        ms = int(span[1]) * {"s": 1000, "m": 60000, "h": 3600000, "d": 86400000}[span[2]]
        require(ms <= 86400000)
        profile[name] = {**spec, "timespan_ms": ms, "level": doc["level"]}
    return profile


RULE_FILE = Path(__file__).resolve().parents[2] / "rules" / "ps2.yml"
with RULE_FILE.open("rb") as stream:
    _data = stream.read(65537)
PROFILE = load_profile(_data)
PROFILE_HASH = hashlib.sha256(_data).hexdigest()
