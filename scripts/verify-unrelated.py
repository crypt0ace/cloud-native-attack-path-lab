#!/usr/bin/env python3
"""Compare read-only Docker inventory against the recorded TASK-01 baseline."""
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
evidence = root / "evidence/task-01"
baseline = [json.loads(line) for line in (evidence / "containers-before.jsonl").read_text().splitlines()]
current = [json.loads(line) for line in subprocess.check_output(
    ["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"], text=True).splitlines()]
by_id = {item["ID"]: item for item in current}
for item in baseline:
    assert item["ID"] in by_id, f"Unrelated container removed: {item['Names']}"
    for key in ("Names", "Image", "State", "Ports", "Networks"):
        old, new = item[key], by_id[item["ID"]][key]
        # Docker renders network/port maps in an unspecified display order.
        if key in ("Ports", "Networks"):
            old = {part.strip() for part in old.split(",") if part.strip()}
            new = {part.strip() for part in new.split(",") if part.strip()}
        assert old == new, f"Unrelated container changed: {item['Names']} {key}"
old_networks = [json.loads(line) for line in (evidence / "networks-before.jsonl").read_text().splitlines()]
new_networks = [json.loads(line) for line in subprocess.check_output(
    ["docker", "network", "ls", "--format", "{{json .}}"], text=True).splitlines()]
assert {(n["ID"], n["Name"]) for n in old_networks} <= {(n["ID"], n["Name"]) for n in new_networks}
volume_baseline = evidence / "unrelated-volumes.json"
if volume_baseline.exists():
    expected = set(json.loads(volume_baseline.read_text()))
    actual = set(subprocess.check_output(["docker", "volume", "ls", "-q"], text=True).split())
    assert expected <= actual, "Unrelated Docker volumes removed"
    print(f"PASS: {len(expected)} unrelated Docker volumes retained.")
print(f"PASS: {len(baseline)} unrelated containers retain IDs, images, states, ports and networks; "
      f"{len(old_networks)} existing Docker networks retained.")
