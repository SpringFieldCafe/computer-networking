"""从当前综合实验批次的原文复核路由和 Client1 应答。"""

import json
from pathlib import Path

import comprehensive_lab as lab
from station_session import parse_station_ping


def read_json(path, empty):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else empty


def checked_batch(project, package):
    records = (project.parent / "records").resolve()
    package = package.resolve()
    if records.parent != project.parent or package.parent != records:
        raise ValueError("记录目录须位于所选工程的 records 下。")
    return package


def verified_routes(package):
    observed = {}
    for router, expected in lab.RIP_ROUTES.items():
        table = package / f"{router}-routing-table.txt"
        if table.is_file():
            values = lab.observed_rip_routes(table.read_text(encoding="utf-8"), router)
            if values == expected:
                observed[router] = values
    return observed


def verified_pings(package):
    summaries = read_json(package / "client1-results.json", [])
    targets = {target: target for target in lab.PING_TARGETS}
    targets[lab.DOMAIN] = lab.ENDPOINTS["WWW"][0]
    verified = {}
    for item in summaries:
        target = item.get("target")
        expected = targets.get(target)
        if expected is None or item.get("status") != "completed" or not item.get("raw_file"):
            continue
        raw_file = Path(item["raw_file"]).resolve()
        if not raw_file.is_relative_to(package) or not raw_file.is_file():
            continue
        metadata = raw_file.with_suffix(".json").resolve()
        if not metadata.is_relative_to(package):
            continue
        snapshot = read_json(metadata, {})
        raw = snapshot.get("raw_text", "")
        if (snapshot.get("status") != "completed" or snapshot.get("boundary_verified") is not True
                or snapshot.get("command") != f"ping {target} -c 4 -w 1000" or not raw):
            continue
        result = parse_station_ping(raw, target, expected)
        if result["target_verified"] and not result["unknown"]:
            verified[target] = result
    return verified
