"""准备综合实验的 eNSP 工程和配置，按课件采集 R1 路由表。"""

import argparse
from datetime import datetime
from ipaddress import IPv4Interface
from pathlib import Path
import re
import socket
import sys
from uuid import uuid4
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "local"
sys.path.insert(0, str(ROOT.parent / "exp5" / "scripts"))
from transport_lab import HTTP_FILE, SLOTS, add_label, endpoint_settings, read_topology
from rip_lab import ConsoleError, ETH0, ETH1, GE0, ROUTER_INDEX, query

MASK = "255.255.255.0"
DOMAIN = "www.qq.com"
POSITIONS = {
    "R1": ("Router", 135, 180), "R2": ("Router", 502, 180),
    "LSW1": ("S3700", 135, 336), "LSW2": ("S3700", 502, 336), "LSW4": ("S3700", 826, 180),
    "Client1": ("PC", 135, 475), "Client2": ("Client", 395, 475), "Client3": ("PC", 604, 475),
    "DNS": ("Server", 978, 72), "WWW": ("Server", 978, 180),
}
CONSOLE_PORTS = {"R1": 2500, "R2": 2501, "LSW1": 2502, "LSW2": 2503, "LSW4": 2504}

ROUTER_IPS = {
    "R1": {ETH0: "192.168.1.254", ETH1: "192.168.2.254"},
    "R2": {ETH0: "192.168.2.253", ETH1: "192.168.3.254", GE0: "192.168.4.254"},
}
ENDPOINTS = {
    "Client1": ("192.168.1.1", ROUTER_IPS["R1"][ETH0]),
    "Client2": ("192.168.3.2", ROUTER_IPS["R2"][ETH1]),
    "Client3": ("192.168.3.3", ROUTER_IPS["R2"][ETH1]),
    "DNS": ("192.168.4.6", ROUTER_IPS["R2"][GE0]),
    "WWW": ("192.168.4.8", ROUTER_IPS["R2"][GE0]),
}
DNS_IP = ENDPOINTS["DNS"][0]

# PPT 给定路由器接口。交换机选 Ethernet0/0/1 接上联，Ethernet0/0/2 起接终端。
LINKS = (
    ("R1", ROUTER_INDEX[ETH1], "R2", ROUTER_INDEX[ETH0]),
    ("R1", ROUTER_INDEX[ETH0], "LSW1", "0"), ("LSW1", "1", "Client1", "0"),
    ("R2", ROUTER_INDEX[ETH1], "LSW2", "0"), ("LSW2", "1", "Client2", "0"),
    ("LSW2", "2", "Client3", "0"), ("R2", ROUTER_INDEX[GE0], "LSW4", "0"),
    ("LSW4", "1", "DNS", "0"), ("LSW4", "2", "WWW", "0"),
)
ROUTER_LABELS = (
    ("R1", ETH0, 10, 244), ("R1", ETH1, 192, 133), ("R2", ETH0, 280, 202),
    ("R2", ETH1, 379, 246), ("R2", GE0, 592, 133),
)
PING_TARGETS = (ENDPOINTS["Client2"][0], ENDPOINTS["Client3"][0], DOMAIN)
R1_REMOTE_PREFIXES = ("192.168.3.0/24", "192.168.4.0/24")
RIP_ROUTES = {
    "R1": dict.fromkeys(R1_REMOTE_PREFIXES, ROUTER_IPS["R2"][ETH0]),
    "R2": {str(IPv4Interface(ENDPOINTS["Client1"][0] + "/24").network): ROUTER_IPS["R1"][ETH1]},
}


def parameters(name, mac):
    model = POSITIONS[name][0]
    ip, gateway = ENDPOINTS[name]
    dns = DNS_IP if model in ("PC", "Client") else "0.0.0.0"
    return endpoint_settings(model, ip, MASK, gateway, dns, mac)


def router_commands(name):
    commands = ["undo terminal monitor", "system-view", f"sysname {name}"]
    addresses = ROUTER_IPS[name]
    for interface, ip in addresses.items():
        commands.extend((f"interface {interface}", f"ip address {ip} {MASK}", "quit"))
    commands.extend(("rip 1", "version 2"))
    for ip in addresses.values():
        commands.append(f"network {IPv4Interface(ip + '/24').network.network_address}")
    return commands + ["return"]


def build_topology():
    root = ET.Element("topo", version="1.2.00.510")
    identifiers = {name: uuid4() for name in POSITIONS}
    ids = {name: str(identifier).upper() for name, identifier in identifiers.items()}
    devices = ET.SubElement(root, "devices")
    for name, (model, x, y) in POSITIONS.items():
        mac = "02-" + "-".join(f"{octet:02X}" for octet in identifiers[name].bytes[:5])
        settings = ""
        if name in ENDPOINTS:
            settings = " ".join(f"-{key} {value}" for key, value in parameters(name, mac).items())
            if model == "PC":
                settings = f" {settings} "
        device = ET.SubElement(devices, "dev", id=ids[name], name=name, model=model, poe="0", settings=settings,
                               system_mac=mac, com_port=str(CONSOLE_PORTS.get(name, 0)), bootmode="1" if model == "PC" else "0",
                               cx=f"{x:.6f}", cy=f"{y:.6f}", edit_left=str(x + 27), edit_top=str(y + 54))
        slot = ET.SubElement(device, "slot", number="slot17", isMainBoard="1")
        for media, interface, count in SLOTS[model]:
            ET.SubElement(slot, "interface", sztype=media, interfacename=interface, count=count)

    lines = ET.SubElement(root, "lines")
    for source, start, target, end in LINKS:
        line = ET.SubElement(lines, "line", srcDeviceID=ids[source], destDeviceID=ids[target])
        ET.SubElement(line, "interfacePair", lineName="Copper", srcIndex=start, tarIndex=end)
    ET.SubElement(root, "shapes")
    labels = ET.SubElement(root, "txttips")
    for name, (address, _) in ENDPOINTS.items():
        _, x, y = POSITIONS[name]
        add_label(labels, x - 20, y + 57, address + "/24", width=153)
    for name, interface, x, y in ROUTER_LABELS:
        port = interface.replace("GigabitEthernet", "GE").replace("Ethernet", "E")
        add_label(labels, x, y, f"{port} {ROUTER_IPS[name][interface]}/24", width=221)
    add_label(labels, 896, 281, DOMAIN, width=150)
    ET.indent(root, space="    ")
    return root


def validate_topology(root):
    devices = root.findall("./devices/dev")
    ids = {device.get("id"): device.get("name") for device in devices}
    names = {device.get("name") for device in devices}
    if root.tag != "topo" or names != set(POSITIONS) or len(devices) != len(POSITIONS) or len(ids) != len(devices) or None in ids:
        raise ValueError("设备名称、数量或 ID 与综合实验拓扑不符。")

    for device in devices:
        name = device.attrib["name"]
        model = POSITIONS[name][0]
        if device.get("model") != model or device.get("com_port") != str(CONSOLE_PORTS.get(name, 0)):
            raise ValueError(f"{name} 的设备型号或 Console 端口与准备方案不符。")
        slot = device.find("./slot[@number='slot17'][@isMainBoard='1']")
        ports = () if slot is None else tuple(
            (port.get("sztype"), port.get("interfacename"), port.get("count")) for port in slot.findall("interface"))
        if ports != SLOTS[model]:
            raise ValueError(f"{name} 的主板端口布局错误。")
        if name in ENDPOINTS:
            settings = dict(re.findall(r"-([a-z0-9_]+)\s+(\S+)", device.get("settings", "")))
            expected = parameters(name, "")
            keys = ("simpc_ip", "simpc_mask", "simpc_gateway", "simpc_dns1") if model == "PC" else (
                "ipaddr", "ipmask", "gateway", "ipv4dns")
            if any(settings.get(key) != expected[key] for key in keys):
                raise ValueError(f"{name} 的 IPv4、掩码、网关或 DNS 参数错误。")

    expected_edges = {frozenset(((source, start), (target, end))) for source, start, target, end in LINKS}
    actual_edges = []
    for line in root.findall("./lines/line"):
        source, target = (ids.get(line.get(key)) for key in ("srcDeviceID", "destDeviceID"))
        pairs = line.findall("interfacePair")
        if not source or not target or len(pairs) != 1 or pairs[0].get("lineName") != "Copper":
            raise ValueError("每条连线须使用一对有效铜缆端口。")
        pair = pairs[0]
        actual_edges.append(frozenset(((source, pair.get("srcIndex")), (target, pair.get("tarIndex")))))
    if len(actual_edges) != len(expected_edges) or set(actual_edges) != expected_edges:
        raise ValueError("设备之间的连线或端口与课件不符。")


def figure_directory(batch):
    return ROOT / "figure" / batch.name


def prepare():
    bundle = LOCAL / "topology" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    project = bundle / "综合实验-RIP-DNS-HTTP.topo"
    root = build_topology()
    validate_topology(root)
    bundle.mkdir(parents=True)
    ET.ElementTree(root).write(project, encoding="utf-8", xml_declaration=True)
    for name in ("config", "www", "downloads", "figure", "records"):
        (bundle / name).mkdir()
    figure_directory(bundle).mkdir(parents=True, exist_ok=True)
    for name in ROUTER_IPS:
        (bundle / "config" / f"{name}.cfg").write_text("\n".join(router_commands(name)) + "\n", encoding="ascii")
    (bundle / "www" / HTTP_FILE).write_text(
        "<!doctype html>\n<meta charset=\"utf-8\">\n<title>Comprehensive networking lab</title>\n"
        "<p>eNSP comprehensive lab HTTP test file.</p>\n", encoding="ascii")
    return project


def observed_rip_routes(table, router):
    return {
        prefix: hop for prefix, hop in RIP_ROUTES[router].items()
        if re.search(
            rf"(?im)^\s*{re.escape(prefix)}[ \t]+RIP[ \t]+\d+[ \t]+\d+[ \t]+\S+[ \t]+{re.escape(hop)}[ \t]+",
            table,
        )
    }


def missing_rip_routes(table):
    observed = observed_rip_routes(table, "R1")
    return [prefix for prefix in R1_REMOTE_PREFIXES if prefix not in observed]


def local_project(project=None):
    directory = LOCAL.resolve()
    if project is None:
        choices = sorted((directory / "topology").glob("*/综合实验-RIP-DNS-HTTP.topo"))
        if not choices:
            raise ValueError("请先准备综合实验工程。")
        project = choices[-1]
    project = project.resolve(strict=True)
    if project.suffix.lower() != ".topo" or not project.is_file() or not project.is_relative_to(directory):
        raise ValueError("请选择综合实验 local 目录下的拓扑。")
    validate_topology(read_topology(project))
    return project


def collect_r1(project):
    if not project.resolve().is_relative_to(LOCAL.resolve()):
        raise ValueError("请把工程和实测记录放在 exp-comprehensive/local 下。")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    destination = project.parent / "records" / stamp / "R1-console.txt"
    with socket.create_connection(("127.0.0.1", CONSOLE_PORTS["R1"]), timeout=3) as sock:
        sock.settimeout(0.35)
        destination.parent.mkdir(parents=True)
        print(f"原始 Console 记录 {destination}", flush=True)
        with destination.open("x", encoding="utf-8") as log:
            if not query(sock, "", log).rstrip().endswith("<R1>"):
                raise ConsoleError("请启动本工程的 R1 并回到 <R1> 用户视图。")
            interfaces = query(sock, "display ip interface brief", log)
            for port, ip in ROUTER_IPS["R1"].items():
                if not re.search(rf"(?im)^\s*{re.escape(port)}\s+{re.escape(ip)}/24\s", interfaces):
                    raise ConsoleError(f"R1 的 {port} 未回读到本实验地址 {ip}/24。")
            missing = missing_rip_routes(query(sock, "display ip routing-table", log))
    if missing:
        print("尚未见到预期 RIP 路由 " + "、".join(missing), file=sys.stderr)
        return 1
    print("R1 路由表中两条远端 RIP 路由的下一跳均为 192.168.2.253。")
    return 0


def show_plan(project):
    for name, interfaces in ROUTER_IPS.items():
        for port, ip in interfaces.items():
            print(f"{name:<8} {port:<25} {ip}/24")
    for name, (address, gateway) in ENDPOINTS.items():
        print(f"{name:<8} {address}/24  网关 {gateway}")
    print(f"三台客户端的 DNS 均为 {DNS_IP}。")
    print(f"DNS UDP 53  {DOMAIN} -> {ENDPOINTS['WWW'][0]}")
    print(f"WWW TCP 80  文件根目录 {project.parent / 'www'}")
    print(f"现场截图目录 {figure_directory(project.parent)}")
    print("R1 执行 display ip routing-table，保存实际输出。")
    for target in PING_TARGETS:
        print(f"Client1 执行 ping {target}")
    print(f"Client2 在 HttpClient 获取 http://{DOMAIN}/{HTTP_FILE}，保存至 {project.parent / 'downloads'}。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "plan", "collect"))
    parser.add_argument("project", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            print(prepare())
            return 0
        if args.project is None:
            parser.error("请指定综合实验 .topo 文件")
        validate_topology(read_topology(args.project))
        if args.action == "collect":
            return collect_r1(args.project)
        if args.action == "plan":
            show_plan(args.project.resolve())
        else:
            print("10 台设备、9 条连线、终端 IPv4、网关和 DNS 通过 XML 核对。")
        return 0
    except (ConsoleError, OSError, ValueError, ET.ParseError) as exc:
        parser.exit(1, f"综合实验操作停止：{exc}\n")


if __name__ == "__main__":
    sys.exit(main())
