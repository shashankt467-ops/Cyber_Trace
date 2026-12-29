"""Deterministic, inert PS2 case. Run this file to regenerate case/."""
import csv
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

CASE = Path(__file__).resolve().parent / "case"
START = datetime(2026, 1, 15, tzinfo=timezone.utc)


def generate(directory=CASE):
    directory.mkdir(parents=True, exist_ok=True)
    streams = {name: [] for name in ("auth", "process", "file", "network", "windows")}

    def add(domain, seconds, host="ws1", actor_user="LAB\\alex", **fields):
        at = START + timedelta(seconds=seconds)
        streams[domain].append(dict(timestamp=at.isoformat(), domain=domain, host=host,
                                    actor_user=actor_user, **fields))

    for i in range(1250):
        t = 5 * i
        base = (f"desk-{i % 25:02}", f"LAB\\user{i % 50:02}")
        guid = f"routine-{i}"
        add("auth", t, *base, EventID=4624, target_user=base[1], session=guid)
        add("process", t+1, *base, process_entity_id=guid, process_basename="editor.exe", session=guid)
        add("file", t+2, *base, process_entity_id=guid, path=f"notes/{i}.txt", operation="create")
        add("network", t+3, *base, process_entity_id=guid, dst_ip="192.0.2.20", dst_port=443)

    artifact = hashlib.sha256(b"synthetic artifact").hexdigest()
    for i in range(5):
        add("auth", 7200+60*i, EventID=4625, target_user="LAB\\alex", src_ip="198.51.100.7")
    add("auth", 7560, EventID=4624, target_user="LAB\\alex", session="S", src_ip="198.51.100.7")
    add("process", 7680, session="S", process_entity_id="P", process_basename="powershell.exe")
    add("file", 8100, process_entity_id="P", path="stage.exe", operation="create", file_hash_sha256=artifact)
    add("process", 21600, session="S", process_entity_id="Q", process_parent="P",
        process_basename="stage.exe", file_hash_sha256=artifact)
    add("network", 21720, process_entity_id="Q", dst_ip="203.0.113.8", dst_port=443)
    add("file", 21800, process_entity_id="Q", path="=1+1", message="<script>alert(1)</script>")

    def security(t, code, number, **fields):
        provider = "Eventlog" if code in (1100, 1102) else "Security-Auditing"
        add("windows", t, EventID=code, EventRecordID=number, channel="Security",
            provider="Microsoft-Windows-" + provider, **fields)

    security(6500, 1100, 100)
    security(6560, 4608, 101)
    after = (START + timedelta(seconds=7000)).astimezone(timezone(timedelta(hours=5, minutes=30)))
    security(7000, 4616, 102, PreviousTime=(after+timedelta(seconds=47)).isoformat(),
             NewTime=after.isoformat())
    streams["windows"][-1]["timestamp"] = after.isoformat()
    security(22000, 1102, 119)

    paths = []
    for name, rows in streams.items():
        fmt = "csv" if name in ("file", "process") else "jsonl" if name == "windows" else "json"
        path = directory / f"{name}.{fmt}"
        with path.open("w", encoding="utf-8", newline="") as out:
            if fmt == "csv":
                writer = csv.DictWriter(out, sorted(set().union(*(r.keys() for r in rows))))
                writer.writeheader()
                writer.writerows(rows)
            elif fmt == "jsonl":
                out.writelines(json.dumps(r) + "\n" for r in rows)
            else:
                json.dump(rows, out, indent=2)
        paths.append(path)
    return paths


if __name__ == "__main__":
    for path in generate():
        print(path)
