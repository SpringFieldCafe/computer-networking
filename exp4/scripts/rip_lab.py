"""生成实验四 eNSP 工程，配置 RIPv2，并分阶段采集三台路由器。"""

import argparse
from contextlib import ExitStack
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
sys.path.append(str(ROOT.parent / "exp3" / "scripts"))
from collect_switches import ConsoleError, ERROR, read_prompt
from prepare_topology import PC_DEFAULTS, read_topology

MASK = "255.0.0.0"
ETH0 = "Ethernet0/0/0"
ETH1 = "Ethernet0/0/1"
GE0 = "GigabitEthernet0/0/0"
PC_PORT = "GE0/0/1"
ROUTERS = {"R1": 2300, "R2": 2301, "R3": 2302}

# 拓扑和地址按 PPT 第 17 页，PC 端口使用 eNSP 实际显示名。
LINKS = (
    (("PC1", PC_PORT, "10.0.0.1"), ("R1", ETH0, "10.0.0.4")),
    (("R1", ETH1, "20.0.0.7"), ("R2", ETH0, "20.0.0.9")),
    (("R2", ETH1, "30.0.0.2"), ("R3", ETH0, "30.0.0.1")),
    (("R1", GE0, "50.0.0.1"), ("R3", GE0, "50.0.0.2")),
    (("R3", ETH1, "40.0.0.4"), ("PC2", PC_PORT, "40.0.0.2")),
)
HOSTS = {"PC1": (LINKS[0][0][2], LINKS[0][1][2]),
         "PC2": (LINKS[4][1][2], LINKS[4][0][2])}
POSITIONS = {"PC1": (65, 280), "R1": (280, 280), "R2": (505, 85),
             "R3": (730, 280), "PC2": (945, 280)}
CAPTURE_LABELS = ((84, 338), (165, 139), (666, 139), (414, 315), (755, 338))

# 内置旧版 Router 的主板端口顺序与课件一致。PC 按原生 PC 单口格式。
ROUTER_SLOTS = (("Ethernet", "Ethernet", "2"), ("Ethernet", "GE", "4"), ("Serial", "Serial", "4"))
PC_SLOTS = (("Ethernet", "GE", "1"),)
ROUTER_INDEX = {ETH0: "0", ETH1: "1", GE0: "2"}

# 仅核对 PPT 要求的两条端到端路径和 R2 的对应学习结果。
# 50.0.0.0/8 在 R2 可能有多个等价下一跳，以实际回读为准。
EXPECTED_HOPS = {
    "normal": {"R1": {"40.0.0.0/8": "50.0.0.2"},
               "R2": {"10.0.0.0/8": "20.0.0.7", "40.0.0.0/8": "30.0.0.1"},
               "R3": {"10.0.0.0/8": "50.0.0.1"}},
    "link-down": {"R1": {"40.0.0.0/8": "20.0.0.9"},
                  "R2": {"10.0.0.0/8": "20.0.0.7", "40.0.0.0/8": "30.0.0.1"},
                  "R3": {"10.0.0.0/8": "30.0.0.2"}},
}


def router_addresses(name):
    return {port: address for link in LINKS for device, port, address in link if device == name}


def router_commands(name):
    commands = ["undo terminal monitor", "system-view", f"sysname {name}"]
    addresses = router_addresses(name)
    for port, address in addresses.items():
        commands += [f"interface {port}", f"ip address {address} {MASK}", "quit"]
    commands += ["rip 1", "version 2"]
    for address in addresses.values():
        commands.append(f"network {IPv4Interface(address + '/8').network.network_address}")
    return commands + ["return"]


def pc_parameters(name):
    ip, gateway = HOSTS[name]
    return {"simpc_ip": ip, "simpc_mask": MASK, "simpc_gateway": gateway}


def project_edge(link):
    return frozenset((name, ROUTER_INDEX[port] if name in ROUTERS else "0") for name, port, _ in link)


def build_topology():
    root = ET.Element("topo", version="1.2.00.510")
    devices = ET.SubElement(root, "devices")
    ids = {name: str(uuid4()).upper() for name in POSITIONS}
    for name, (x, y) in POSITIONS.items():
        is_router = name in ROUTERS
        mac = "02-" + "-".join(re.findall(r"..", ids[name].replace("-", "")[:10]))
        settings = ""
        if not is_router:
            parameters = {**pc_parameters(name), "simpc_mac": mac, **dict(PC_DEFAULTS)}
            settings = " " + "  ".join(f"-{key} {val}" for key, val in parameters.items()) + " "
        device = ET.SubElement(devices, "dev", id=ids[name], name=name, poe="0",
                               model="Router" if is_router else "PC", settings=settings,
                               system_mac=mac if is_router else "", com_port=str(ROUTERS.get(name, 0)),
                               bootmode="0" if is_router else "1", cx=f"{x:.6f}", cy=f"{y:.6f}",
                               edit_left=str(x + 27), edit_top=str(y + 54))
        slot = ET.SubElement(device, "slot", number="slot17", isMainBoard="1")
        for media, interface, count in ROUTER_SLOTS if is_router else PC_SLOTS:
            ET.SubElement(slot, "interface", sztype=media, interfacename=interface, count=count)

    lines = ET.SubElement(root, "lines")
    for (source, source_port, _), (target, target_port, _) in LINKS:
        line = ET.SubElement(lines, "line", srcDeviceID=ids[source], destDeviceID=ids[target])
        ET.SubElement(line, "interfacePair", lineName="Copper",
                      srcIndex=ROUTER_INDEX[source_port] if source in ROUTERS else "0",
                      tarIndex=ROUTER_INDEX[target_port] if target in ROUTERS else "0")
    ET.SubElement(root, "shapes")
    tips = ET.SubElement(root, "txttips")
    for window, ((source, target), (x, y)) in enumerate(zip(LINKS, CAPTURE_LABELS), 1):
        ET.SubElement(tips, "txttip", left=str(x), top=str(y), right=str(x + 225), bottom=str(y + 19),
                      content=f"window {window}  {source[2]} - {target[2]}", fontname="Consolas",
                      fontstyle="0", editsize="100", txtcolor="-16777216", txtbkcolor="-7278960", charset="1")
    ET.indent(root, space="    ")
    return root


def validate_topology(root, phase="normal"):
    devices = root.findall("./devices/dev")
    names = {device.get("name") for device in devices}
    ids = {device.get("id"): device.get("name") for device in devices}
    if root.tag != "topo" or names != set(POSITIONS) or len(devices) != 5 or None in ids or len(ids) != 5:
        raise ValueError("拓扑应有 PC1、PC2、R1、R2、R3 五个独立设备。")

    ports = {}
    for device in devices:
        name = device.attrib["name"]
        is_router = name in ROUTERS
        if device.get("model") != ("Router" if is_router else "PC"):
            raise ValueError(f"{name} 的设备型号与本实验拓扑不符。")
        slot = device.find("./slot[@number='slot17'][@isMainBoard='1']")
        interfaces = () if slot is None else tuple(
            (item.get("sztype"), item.get("interfacename"), item.get("count")) for item in slot.findall("interface"))
        if interfaces != (ROUTER_SLOTS if is_router else PC_SLOTS):
            raise ValueError(f"{name} 的主板端口索引与课件布局不符。")
        if is_router:
            ports[name] = int(device.get("com_port", 0))
        else:
            settings = dict(re.findall(r"-(simpc_\w+)\s+(\S+)", device.get("settings", "")))
            expected_ipv4 = pc_parameters(name)
            ipv4 = {parameter: settings.get(parameter) for parameter in expected_ipv4}
            if ipv4 != expected_ipv4 or settings.get("simpc_dhcp_state", "0") != "0":
                raise ValueError(f"{name} 的静态 IPv4 参数与课件不符。")

    if len(set(ports.values())) != len(ROUTERS) or any(not 1 <= port <= 65535 for port in ports.values()):
        raise ValueError("三个 Router 的 Console 端口应有效且互不重复。")

    actual_edges = []
    for line in root.findall("./lines/line"):
        ends = [ids.get(line.get(key)) for key in ("srcDeviceID", "destDeviceID")]
        pairs = line.findall("interfacePair")
        if None in ends or len(pairs) != 1 or pairs[0].get("lineName") != "Copper":
            raise ValueError("每条链路应包含两个已知设备间的一对铜缆端口。")
        actual_edges.append(frozenset(zip(ends, (pairs[0].get("srcIndex"), pairs[0].get("tarIndex")))))
    expected = {project_edge(link) for link in LINKS}
    allowed = [expected]
    if phase == "link-down":
        allowed.append(expected - {project_edge(LINKS[3])})
    if len(actual_edges) != len(set(actual_edges)) or set(actual_edges) not in allowed:
        raise ValueError("端口或连线与 PPT 第 17 页不符，只允许断链阶段缺少 window 4。")
    return {name: ports[name] for name in ROUTERS}


def prepare():
    project = LOCAL / "topology" / datetime.now().strftime("%Y%m%d-%H%M%S-%f") / "实验4-RIPv2.topo"
    root = build_topology()
    validate_topology(root)
    project.parent.mkdir(parents=True)
    ET.ElementTree(root).write(project, encoding="utf-8", xml_declaration=True)
    config = project.parent / "config"
    config.mkdir()
    for name in ROUTERS:
        (config / f"{name}.cfg").write_text("\n".join(router_commands(name)) + "\n", encoding="ascii")
    for phase in EXPECTED_HOPS:
        (project.parent / "captures" / phase).mkdir(parents=True)
    (project.parent / "figure").mkdir()
    (project.parent / "records").mkdir()
    return project


def query(sock, command, log):
    sock.sendall(command.encode("ascii") + b"\r\n")
    log.write(f"\n>>> {command}\n")
    log.flush()
    try:
        response = read_prompt(sock)
    except ConsoleError as exc:
        log.write(exc.partial)
        raise
    log.write(response + "\n")
    log.flush()
    if ERROR.search(response) or re.search(r"(?m)^\s*\^\s*$", response):
        raise ConsoleError(f"设备拒绝命令 {command}，请查看该设备的 Console 记录。")
    return response


def collect(project, phase, apply=False, *, output=None):
    project = Path(project).resolve()
    if not project.is_relative_to(LOCAL.resolve()):
        raise ValueError("请把工程及其结果放在 exp4/local 下。")
    ports = validate_topology(read_topology(project), phase)
    if output is None:
        action = "configure" if apply else phase
        output = project.parent / "records" / (action + "-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    output = Path(output).resolve()
    if not output.is_relative_to(LOCAL.resolve()):
        raise ValueError("请把 Console 记录保存在 exp4/local 下。")
    output.mkdir(parents=True)
    print(f"Console 原始输出目录 {output}", flush=True)
    snapshots = {}
    with ExitStack() as stack:
        consoles = {}
        for name, port in ports.items():
            log = stack.enter_context((output / f"{name}.txt").open("x", encoding="utf-8"))
            try:
                sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
            except OSError as exc:
                raise ConsoleError(f"{name} 的本机 Console 端口 {port} 未就绪。请先打开本工程并启动设备。") from exc
            sock.settimeout(0.35)
            greeting = query(sock, "", log)
            prompt = greeting.strip().splitlines()[-1].strip()
            allowed_prompts = (f"<{name}>", "<Huawei>", "<HUAWEI>") if apply else (f"<{name}>",)
            if prompt not in allowed_prompts:
                raise ConsoleError(f"{name} 的 {port} 端口当前提示符为 {prompt!r}，请核对工程及设备用户视图。")
            interfaces = query(sock, "display interface brief", log)
            if any(not re.search(rf"(?im)^\s*{re.escape(port)}\s", interfaces) for port in router_addresses(name)):
                raise ConsoleError(f"{name} 的端口与课件不符。")
            consoles[name] = (sock, log)

        for name, (sock, log) in consoles.items():
            if apply:
                for command in router_commands(name):
                    query(sock, command, log)
            interface_output = query(sock, "display ip interface brief", log)
            routing_output = query(sock, "display ip routing-table", log)
            snapshots[name] = (interface_output, routing_output)

    mismatches = []
    for name, (interfaces, routes) in snapshots.items():
        for port, address in router_addresses(name).items():
            if not re.search(rf"(?im)^\s*{re.escape(port)}\s+{re.escape(address)}/8\s", interfaces):
                mismatches.append(f"{name} {port} 预期地址 {address}/8")
        if apply:
            continue
        for destination, hop in EXPECTED_HOPS[phase][name].items():
            prefix = re.escape(destination)
            next_hop = re.escape(hop)
            if not re.search(rf"(?im)^\s*{prefix}[ \t]+RIP[ \t]+\d+[ \t]+\d+[ \t]+\S+[ \t]+{next_hop}[ \t]+", routes):
                mismatches.append(f"{name} 到 {destination} 预期 RIP 下一跳 {hop}")
        if phase == "link-down" and name in ("R1", "R3") and re.search(
                r"(?im)^\s*50\.0\.0\.0/8[ \t]+Direct[ \t]+", routes):
            mismatches.append(f"{name} 仍有 50.0.0.0/8 直连路由，请核对 window 4 是否断开")
    if mismatches:
        print("待核对项目", *mismatches, sep="\n", file=sys.stderr)
        return 1
    print("三台设备接口地址回读一致。" if apply else f"{phase} 阶段三台设备的 RIP 下一跳核对通过。")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "configure", "collect"))
    parser.add_argument("project", nargs="?", type=Path, help="本批实验工程 .topo")
    parser.add_argument("--phase", choices=EXPECTED_HOPS, default="normal")
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            print(prepare())
            return 0
        if args.project is None:
            parser.error("此操作需要指定本批 .topo 文件")
        if args.action == "check":
            ports = validate_topology(read_topology(args.project), args.phase)
            print("5 台设备、PC 地址、端口与连线通过 XML 校验。")
            print("Console " + ", ".join(f"{name}={port}" for name, port in ports.items()))
            return 0
        if args.action == "configure" and args.phase != "normal":
            parser.error("请在链路完整时配置并开启 RIPv2")
        return collect(args.project, args.phase, apply=args.action == "configure")
    except (ConsoleError, OSError, ValueError, ET.ParseError) as exc:
        parser.exit(1, f"实验四操作停止：{exc}\n")


if __name__ == "__main__":
    sys.exit(main())
