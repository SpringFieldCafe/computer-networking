"""配置和核对综合实验的模拟服务器及终端。"""

from dataclasses import replace
from hashlib import sha256
import json
import re
from shutil import copy2
import time

import comprehensive_lab as lab
from native_windows import child_device, record_photo
from router_session import save_json
from pc_console import PCConsole, Win32Native, parse_ping
import server_session


def setup_services(project, pid, package, figures):
    folder = (project.parent / "www").resolve()
    if not folder.is_relative_to(project.parent) or not (folder / lab.HTTP_FILE).is_file():
        raise ValueError("本轮的 WWW 根目录缺少测试文件。")
    dns = child_device(pid, "DNS")
    www = child_device(pid, "WWW")
    with server_session.accessibility():
        native, windows, root = dns
        native.configure_dns(windows, entries={lab.DOMAIN: lab.ENDPOINTS["WWW"][0]})
        listing = server_session.control(windows, "SysListView32", 1011)
        result = {"dns": {"ip": lab.DNS_IP, "port": 53, "records": native.dns_rows(listing)}}
        record_photo(pid, native, root.hwnd, figures / "dns.png", package)

        native, windows, root = www
        native.configure_files(
            windows, folder, "80", tree_id=3006, port_id=3013, root_id=3004,
            browse_id=3005, start_id=3007, stop_id=3012,
        )
        result["www"] = {"ip": lab.ENDPOINTS["WWW"][0], "port": 80, "file": lab.HTTP_FILE}
        record_photo(pid, native, root.hwnd, figures / "www.png", package)
    save_json(package / "server-results.json", result)
    print("DNS 记录和 WWW 根目录均已回读。", flush=True)


class ClientWindows(Win32Native):
    """仅把综合实验的 Client1 窗口名映射到实验三 PCConsole 的源名。"""

    def windows(self):
        return [replace(w, title="PC1") if w.class_name == "#32770" and
                w.title in ("Client1", "PC-Client1", "PC Client1") else w for w in super().windows()]


def parse_station_ping(raw, target, expected):
    ip, gateway = lab.ENDPOINTS["Client1"]
    if target != expected:
        heading = rf"(?im)^([ \t]*)Ping[ \t]+{re.escape(target)}[ \t]+\[{re.escape(expected)}\][ \t]*:"
        raw, matches = re.subn(heading, rf"\1Ping {expected}:", raw)
        if matches != 1:
            result = parse_ping(raw, expected, 4, source_ip=ip, gateway_ip=gateway)
            return {**result, "unknown": True, "target_verified": False}
    return parse_ping(raw, expected, 4, source_ip=ip, gateway_ip=gateway)


def collect_client(project, pid, package, figures):
    root = lab.read_topology(project)
    dev = next(node for node in root.findall("devices/dev") if node.get("name") == "Client1")
    ip, gateway = lab.ENDPOINTS["Client1"]
    console = PCConsole(pid, {"PC1": {"ip": ip, "gateway": gateway, "mask": lab.MASK,
                                     "mac": dev.get("system_mac")}},
                        native=ClientWindows(pid), local_root=lab.LOCAL, capture_screenshots=False)
    probe = console.probe(output_dir=package)
    if probe["status"] != "ready":
        raise RuntimeError("打开 Client1 的「命令行」页后再接续操作。" + str(probe.get("error", "")))
    results = []
    initial = package / "client1-results.json"
    retained = package / "client1-first-run.json"
    if initial.is_file() and not retained.exists():
        copy2(initial, retained)
    targets = [(target, target) for target in lab.PING_TARGETS[:2]]
    targets.append((lab.DOMAIN, lab.ENDPOINTS["WWW"][0]))
    for index, (target, expected_ip) in enumerate(targets, 1):
        identity = console._preflight("PC1", package)
        output = console._execute("PC1", f"ping {target} -c 4 -w 1000", package)
        parsed = parse_station_ping(output["raw_text"], target, expected_ip)
        results.append({"target": target, "expected_ip": expected_ip, "status": output["status"],
                        "ipconfig": identity["raw_file"], "raw_file": output["raw_file"], **parsed})
        save_json(package / "client1-results.json", results)
        if parsed["received"]:
            record_photo(pid, console.native, output["control_handle"], figures / f"ping-{index}.png", package)
        print(target, output["status"], parsed, flush=True)


def find_http_client(project, pid):
    root = lab.read_topology(project)
    device = next(node for node in root.findall("./devices/dev") if node.get("name") == "Client2")
    expected = re.search(r"(?:^|\s)-eth\s+(\S+)", device.get("settings", ""))
    if not expected:
        raise ValueError("所选工程未声明 Client2 的模拟 MAC。")
    native, windows, dialog = child_device(pid, "Client2")
    mac = native.text(server_session.control(windows, "Edit", 1003).hwnd)
    if re.sub(r"[-:]", "", mac).casefold() != re.sub(r"[-:]", "", expected[1]).casefold():
        raise RuntimeError("Client2 实际 MAC 与所选工程不一致。")
    return native, windows, dialog


HTTP_STATUS = re.compile(r"(?m)^[ \t]*HTTP/\d(?:\.\d)?[ \t]+(\d{3})\b")


def http_url():
    return f"http://{lab.DOMAIN}/{lab.HTTP_FILE}"


def http_client(project, pid, package, figures):
    download = project.parent / "downloads" / lab.HTTP_FILE
    if download.exists():
        finish_download(project, package)
        return
    native, windows, _ = find_http_client(project, pid)
    field = server_session.control(windows, "Edit", 4000)
    output = server_session.control(windows, "Edit", 4003, field.parent)
    button = server_session.control(windows, "Button", 4001, field.parent)
    source = project.parent / "www" / lab.HTTP_FILE
    digest = sha256(source.read_bytes()).hexdigest()
    url = http_url()
    native.set_text(field, url)
    before = native.text(output.hwnd)
    native.click(button, asynchronous=True)
    statuses = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        # 控件可能追加回显，也可能用新响应替换整个内容。
        raw = native.text(output.hwnd).removeprefix(before)
        statuses = HTTP_STATUS.findall(raw)
        if statuses:
            (package / "client2-http-response.txt").write_text(url + "\n" + raw, encoding="utf-8", newline="")
            break
        time.sleep(.35)
    status = int(statuses[0]) if len(statuses) == 1 else None
    save_json(package / "http-result.json", {
        "url": url, "http_status": status, "http_200": status == 200, "expected_sha256": digest, "verified": False,
    })
    if len(statuses) > 1:
        raise RuntimeError("Client2 本次回显含多条 HTTP 状态行，请核对响应原文。")
    if status != 200:
        raise RuntimeError(f"Client2 尚未取得 HTTP 200，已记录状态 {status}。")
    record_photo(pid, native, field.parent, figures / "http.png", package)
    print(f"Client2 已收到 HTTP 200。请用保存窗口把文件保存到 {download}。", flush=True)


def confirmed_http_response(package):
    evidence = package / "http-result.json"
    if not evidence.is_file():
        raise ValueError("当前批次缺少 Client2 的 HTTP 记录。")
    response = json.loads(evidence.read_text(encoding="utf-8-sig"))
    if (not isinstance(response, dict) or response.get("url") != http_url()
            or response.get("http_200") is not True or response.get("http_status", 200) != 200):
        raise ValueError("当前批次缺少本次 HTTP 200 回读。")
    transcript = package / "client2-http-response.txt"
    if not transcript.is_file():
        raise ValueError("Client2 的 HTTP 响应原文缺失。")
    url, _, raw = transcript.read_text(encoding="utf-8-sig").partition("\n")
    if url != response["url"] or HTTP_STATUS.findall(raw) != ["200"]:
        raise ValueError("Client2 的 HTTP 响应原文与本批次的 200 记录不一致。")
    return response


def compare_download(project, response):
    download = (project.parent / "downloads" / lab.HTTP_FILE).resolve()
    source = (project.parent / "www" / lab.HTTP_FILE).resolve()
    for file in (download, source):
        if not file.is_relative_to(project.parent) or not file.is_file():
            raise ValueError("请把 WWW 源文件及 Client2 下载保存在当前批次。")
    if response.get("http_200") is not True or response.get("url") != http_url():
        raise ValueError("当前批次缺少本次 HTTP 200 回读。")
    expected = sha256(source.read_bytes()).hexdigest()
    received = sha256(download.read_bytes()).hexdigest()
    if received != expected:
        raise ValueError("Client2 下载与本轮服务端文件的 SHA-256 不一致。")
    # 早期批次只在下载核对完成后保存 sha256。
    for key in ("expected_sha256", "sha256"):
        if key in response and response[key] != received:
            raise ValueError("Client2 下载与本批次归档的 SHA-256 不一致。")
    return {**response, "file": download.name, "bytes": download.stat().st_size,
            "sha256": received, "verified": True}


def finish_download(project, package):
    evidence = package / "http-result.json"
    result = compare_download(project, confirmed_http_response(package))
    save_json(evidence, result)
    print(f"Client2 下载已核对：{result['file']}，{result['bytes']} 字节。", flush=True)
    return result
