"""从当前综合实验批次的原文复核路由和 Client1 应答。"""

import json
from pathlib import Path

import comprehensive_lab as lab
from station_session import compare_download, confirmed_http_response, parse_station_ping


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
        command = f"ping {target} -c 4 -w 1000"
        if (snapshot.get("status") != "completed" or snapshot.get("boundary_verified") is not True
                or snapshot.get("command") != command or not raw):
            continue
        before, after = snapshot.get("before_text"), snapshot.get("after_text")
        if (not isinstance(before, str) or not isinstance(after, str) or not after.startswith(before)
                or raw != after[len(before):]):
            continue
        echo = raw.lstrip().partition("\n")[0].removeprefix("PC>").strip()
        if echo != command:
            continue
        transcript = f"=== BEFORE (原文) ===\n{before}\n=== AFTER (原文) ===\n{after}"
        if raw_file.read_bytes() != transcript.encode("utf-8"):
            continue
        result = parse_station_ping(raw, target, expected)
        if result["target_verified"] and not result["unknown"]:
            verified[target] = result
    return verified


def verified_dns(dns):
    if not isinstance(dns, dict) or dns.get("ip") != lab.DNS_IP or dns.get("port") != 53:
        return False
    records = dns.get("records")
    if not isinstance(records, list):
        return False
    addresses = set()
    for row in records:
        if not isinstance(row, list) or len(row) != 2 or not all(isinstance(v, str) for v in row):
            return False
        name, address = row
        if name.casefold().rstrip(".") == lab.DOMAIN:
            addresses.add(address)
    return addresses == {lab.ENDPOINTS["WWW"][0]}


def summarize(project, package):
    package = checked_batch(project, package)
    routes = verified_routes(package)
    pings = verified_pings(package)
    pending = [f"{role} RIP 路由回读" for role in lab.ROUTER_IPS if role not in routes]
    pending.extend(
        f"Client1 ping {target}" for target in lab.PING_TARGETS if not pings.get(target, {}).get("received")
    )
    servers = read_json(package / "server-results.json", {})
    if not verified_dns(servers.get("dns")):
        pending.append("DNS 主机记录与端口回读")
    www = servers.get("www", {})
    if any(www.get(key) != value for key, value in (
        ("ip", lab.ENDPOINTS["WWW"][0]), ("port", 80), ("file", lab.HTTP_FILE)
    )):
        pending.append("WWW 地址、端口与测试文件回读")
    try:
        http = compare_download(project, confirmed_http_response(package))
    except (OSError, ValueError) as exc:
        http = {}
        pending.append(str(exc))
    return {"routes": routes, "pings": pings, "http": http, "pending": pending}
