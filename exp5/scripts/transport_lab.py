"""生成并核对实验五的 eNSP 拓扑、路由器配置和服务测试文件。"""

import argparse
import json
from datetime import datetime
from pathlib import Path
import re
import sys
from uuid import uuid4
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "local"
sys.path.insert(0, str(ROOT.parent / "exp4" / "scripts"))
from rip_lab import ETH0, PC_DEFAULTS, PC_SLOTS, ROUTER_SLOTS, read_topology

ROUTER_IP = {"R1": "2.2.2.1", "R2": "2.2.2.2"}
APP_IP = {"Client": "1.1.1.1", "PC1": "1.1.1.5", "DNS": "1.1.1.2", "WWW": "1.1.1.3", "FTP": "1.1.1.4"}
APP_MASK = "255.255.255.0"
DOMAIN = "www.hubu.edu.cn"
FTP_DOMAIN = "ftp.hubu.edu.cn"
HTTP_FILE = "default.htm"
FTP_FILE = "download.txt"
TELNET_PLACEHOLDERS = ("__TELNET_USERNAME__", "__TELNET_PASSWORD__")
CONSOLES = {"R1": 2400, "R2": 2401, "LSW1": 2402}

# 第 3 页的两组拓扑。课件未标注 LSW1 的端口序号，统一用 Ethernet0/0/1 到 5。
DEVICES = {
    "Client": ("Client", 75, 145), "PC1": ("PC", 75, 320), "LSW1": ("S3700", 425, 222),
    "DNS": ("Server", 775, 58), "WWW": ("Server", 775, 222), "FTP": ("Server", 775, 374),
    "R1": ("Router", 210, 510), "R2": ("Router", 650, 510),
}
LINKS = tuple((name, 0, "LSW1", index) for index, name in enumerate(APP_IP)) + (("R1", 0, "R2", 0),)
SLOTS = {
    "Router": ROUTER_SLOTS,
    "S3700": (("Ethernet", "Ethernet", "22"), ("Ethernet", "GE", "2")),
    "PC": PC_SLOTS,
    "Client": (("Ethernet", "Ethernet", "1"),),
    "Server": (("Ethernet", "Ethernet", "1"),),
}


def endpoint_settings(model, ip, mask, gateway, dns, mac):
    if model == "PC":
        settings = {"simpc_ip": ip, "simpc_mask": mask, "simpc_gateway": gateway,
                    "simpc_mac": mac, **dict(PC_DEFAULTS)}
        settings["simpc_dns1"] = dns
        return settings
    # Client/Server 进程的原生参数与 PC 的 simpc_* 参数不同。
    return {"domain": "0", "eth": mac, "ipaddr": ip, "ipmask": mask, "gateway": gateway,
            "ipv6addr": "2000::2", "ipv6gateway": "2000::1", "prefixlen": "64",
            "ipv4dns": dns, "ipv6dns": "3000::1", "dnslist": "NULL"}


def app_settings(name, mac):
    dns = APP_IP["DNS"] if name in ("Client", "PC1") else "0.0.0.0"
    return endpoint_settings(DEVICES[name][0], APP_IP[name], APP_MASK, "0.0.0.0", dns, mac)


def read_telnet_credentials(path):
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("本地 Telnet 配置须使用 UTF-8 JSON。") from None
    if not isinstance(config, dict):
        raise ValueError("本地 Telnet 配置须包含 username 和 password。")
    username, password = config.get("username"), config.get("password")
    if not all(isinstance(value, str) and re.fullmatch(r"[!-~]+", value)
               for value in (username, password)):
        raise ValueError("Telnet 用户名和口令各须为一个无空格的可打印 ASCII 字符串。")
    return username, password


def router_commands(name, credentials=TELNET_PLACEHOLDERS):
    commands = ("undo terminal monitor", "system-view", f"sysname {name}", f"interface {ETH0}",
                f"ip address {ROUTER_IP[name]} 255.0.0.0", "quit")
    if name == "R2":
        username, password = credentials
        commands += ("telnet server enable", "aaa", f"local-user {username} password cipher {password}",
                     f"local-user {username} privilege level 3", f"local-user {username} service-type telnet", "quit",
                     "user-interface vty 0 4", "authentication-mode aaa", "user privilege level 3",
                     "protocol inbound telnet", "quit")
    return commands + ("return",)


def add_label(parent, x, y, content, width=150):
    ET.SubElement(parent, "txttip", left=str(x), top=str(y), right=str(x + width), bottom=str(y + 19),
                  content=content, fontname="Consolas", fontstyle="0", editsize="100", txtcolor="-16777216",
                  txtbkcolor="-7278960", charset="1")


def build_topology():
    root = ET.Element("topo", version="1.2.00.510")
    ids = {name: uuid4() for name in DEVICES}
    devices = ET.SubElement(root, "devices")
    for name, (model, x, y) in DEVICES.items():
        mac = "02-" + "-".join(f"{part:02X}" for part in ids[name].bytes[:5])
        params = app_settings(name, mac) if name in APP_IP else {}
        settings = " ".join(f"-{key} {value}" for key, value in params.items())
        if model == "PC":
            settings = f" {settings} "
        device = ET.SubElement(devices, "dev", id=str(ids[name]).upper(), name=name, model=model, poe="0",
                               settings=settings, system_mac=mac, com_port=str(CONSOLES.get(name, 0)),
                               bootmode="1" if model == "PC" else "0", cx=f"{x:.6f}", cy=f"{y:.6f}",
                               edit_left=str(x + 27), edit_top=str(y + 54))
        slot = ET.SubElement(device, "slot", number="slot17", isMainBoard="1")
        for media, interface, count in SLOTS[model]:
            ET.SubElement(slot, "interface", sztype=media, interfacename=interface, count=count)

    lines = ET.SubElement(root, "lines")
    for source, src_index, target, dst_index in LINKS:
        line = ET.SubElement(lines, "line", srcDeviceID=str(ids[source]).upper(), destDeviceID=str(ids[target]).upper())
        ET.SubElement(line, "interfacePair", lineName="Copper", srcIndex=str(src_index), tarIndex=str(dst_index))
    ET.SubElement(root, "shapes")
    labels = ET.SubElement(root, "txttips")
    for name, address in {**APP_IP, **ROUTER_IP}.items():
        _, x, y = DEVICES[name]
        add_label(labels, x + 8, y + 57, address + (" /24" if name in APP_IP else " /8"))
    add_label(labels, 37, 28, "DNS / HTTP / FTP", width=200)
    add_label(labels, 345, 463, "Telnet TCP 23", width=190)
    ET.indent(root, space="    ")
    return root


def validate_topology(root):
    devices = root.findall("./devices/dev")
    ids = {device.get("id"): device.get("name") for device in devices}
    names = {device.get("name") for device in devices}
    if root.tag != "topo" or names != set(DEVICES) or len(devices) != len(DEVICES) or len(ids) != len(DEVICES) or None in ids:
        raise ValueError("设备数量、名称或 ID 与实验五不符。")

    for device in devices:
        name = device.attrib["name"]
        model = DEVICES[name][0]
        if device.get("model") != model or device.get("com_port") != str(CONSOLES.get(name, 0)):
            raise ValueError(f"{name} 的设备型号或 Console 端口错误。")
        slot = device.find("./slot[@number='slot17'][@isMainBoard='1']")
        interfaces = () if slot is None else tuple(
            (item.get("sztype"), item.get("interfacename"), item.get("count")) for item in slot.findall("interface"))
        if interfaces != SLOTS[model]:
            raise ValueError(f"{name} 主板端口不符。")
        if name in APP_IP:
            settings = dict(re.findall(r"-([a-z0-9_]+)\s+(\S+)", device.get("settings", "")))
            keys = ("simpc_ip", "simpc_mask", "simpc_gateway", "simpc_dns1") if model == "PC" else (
                "ipaddr", "ipmask", "gateway", "ipv4dns")
            planned = app_settings(name, "")
            if any(settings.get(key) != planned[key] for key in keys):
                raise ValueError(f"{name} 的 IPv4、掩码或 DNS 地址错误。")

    expected = {frozenset(((src, str(a)), (dst, str(b)))) for src, a, dst, b in LINKS}
    actual = []
    for line in root.findall("./lines/line"):
        source = ids.get(line.get("srcDeviceID"))
        target = ids.get(line.get("destDeviceID"))
        pairs = line.findall("interfacePair")
        if not source or not target or len(pairs) != 1 or pairs[0].get("lineName") != "Copper":
            raise ValueError("每条连线须使用一对有效的铜缆端口。")
        actual.append(frozenset(((source, pairs[0].get("srcIndex")), (target, pairs[0].get("tarIndex")))))
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError("连线、端口或两个独立组网与实验五不符。")


def figure_directory(bundle):
    return ROOT / "figure" / bundle.resolve().name


def prepare():
    credentials = read_telnet_credentials(LOCAL / "telnet.json")
    bundle = LOCAL / "topology" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    project = bundle / "实验5-运输层及应用层.topo"
    root = build_topology()
    validate_topology(root)
    bundle.mkdir(parents=True)
    ET.ElementTree(root).write(project, encoding="utf-8", xml_declaration=True)
    for name in ("config", "www", "ftp", "downloads", "captures", "records"):
        (bundle / name).mkdir()
    figure_directory(bundle).mkdir(parents=True, exist_ok=True)
    r2_config = "R2.cfg" if credentials else "R2.cfg.in"
    for router, filename in (("R1", "R1.cfg"), ("R2", r2_config)):
        commands = router_commands(router, credentials or TELNET_PLACEHOLDERS)
        (bundle / "config" / filename).write_text("\n".join(commands) + "\n", encoding="ascii")
    (bundle / "www" / HTTP_FILE).write_text(
        "<!doctype html>\n<meta charset=\"utf-8\">\n<title>Experiment 5 HTTP</title>\n"
        "<p>eNSP experiment 5 HTTP test file.</p>\n", encoding="ascii")
    (bundle / "ftp" / FTP_FILE).write_bytes(b"eNSP experiment 5 FTP test file.\r\n")
    return project


def show_plan(project):
    print("运输层\nR1 Ethernet0/0/0  2.2.2.1/8  <->  2.2.2.2/8 Ethernet0/0/0 R2")
    if (project.parent / "config" / "R2.cfg").is_file():
        print("R2 使用 config/R2.cfg。登录信息见本地 exp5/local/telnet.json。")
    else:
        print("在 config/R2.cfg.in 的副本中填写登录信息，或在本地 exp5/local/telnet.json 设置 username 和 password 后重新准备。")
    print("在 R1–R2 开始抓包后，从 R1 执行 telnet 2.2.2.2，登录后执行 display clock。")
    print("应用层\n所有节点为 /24，应用客户端和 PC1 的 DNS 为 1.1.1.2。")
    for port, (name, address) in enumerate(APP_IP.items(), 1):
        print(f"LSW1 Ethernet0/0/{port}  {name:<6} {address}")
    print(f"DNS UDP 53  {DOMAIN} -> {APP_IP['WWW']}")
    print(f"补充 DNS 记录  {FTP_DOMAIN} -> {APP_IP['FTP']}")
    print(f"HTTP TCP 80  http://{DOMAIN}/{HTTP_FILE}")
    print(f"FTP TCP 21  通过 IPv4 {APP_IP['FTP']}，用 PASV / Binary 下载 {FTP_FILE}。")
    print(f"WWW 文件根目录  {project.parent / 'www'}")
    print(f"FTP 文件根目录  {project.parent / 'ftp'}")
    print(f"客户机保存目录  {project.parent / 'downloads'}")
    print(f"现场截图保存目录  {figure_directory(project.parent)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "plan"))
    parser.add_argument("project", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            print(prepare())
            return
        if args.project is None:
            parser.error("请指定实验五的 .topo 文件")
        validate_topology(read_topology(args.project))
        if args.action == "plan":
            show_plan(args.project.resolve())
        else:
            print("8 台设备、6 条连线、PC 与 Client/Server 参数通过 XML 核对。")
    except (OSError, ValueError, ET.ParseError) as exc:
        parser.exit(1, f"实验五准备停止：{exc}\n")


if __name__ == "__main__":
    main()
