"""核对综合实验的 Console 和路由接口。"""

from contextlib import ExitStack
import json
import re
import socket
import time

import comprehensive_lab as lab
from collect_switches import ConsoleError, console_owners, read_prompt


ROUTERS = tuple(lab.ROUTER_IPS)
PORTS = tuple(lab.CONSOLE_PORTS[name] for name in ROUTERS)


def verify_console_owner(expected_pid):
    if {row["PID"] for row in console_owners(PORTS)} != {expected_pid}:
        raise RuntimeError("当前 Console 所属的 eNSP 实例已改变。")


def vrp_connection(stack, port):
    sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
    sock.settimeout(0.35)
    return sock


def wait_for_router_prompt(sock, role, log):
    started = time.monotonic()
    deadline = started + 100
    print(f"正在等待 {role} 的命令提示符。", flush=True)
    while (remaining := deadline - time.monotonic()) > 0:
        sock.sendall(b"\r\n")
        try:
            welcome = read_prompt(sock, timeout=min(12, remaining))
        except ConsoleError as exc:
            log.write(exc.partial)
            log.flush()
            if str(exc) != "等待设备提示符超时":
                raise
            elapsed = int(time.monotonic() - started)
            print(f"{role} 尚未显示命令提示符，已等待 {elapsed} 秒。", flush=True)
            continue
        log.write("\n>>> 等待启动后的命令提示符\n" + welcome + "\n")
        log.flush()
        if not re.search(rf"(?m)<(?:{role}|Huawei)>\s*$", welcome):
            raise ConsoleError(f"{role} 未停在可核验的 VRP 用户视图。")
        print(f"{role} Console 已就绪。", flush=True)
        return
    raise ConsoleError(f"{role} Console 已监听，但 100 秒内未出现 <Huawei> 或 <{role}>。"
                       f"请在 eNSP 双击 {role} 检查 CLI，出现提示符后重试。")


def check_interfaces(text, role, *, allow_blank=False):
    for name, ip in lab.ROUTER_IPS[role].items():
        pattern = rf"(?im)^\s*{re.escape(name)}\s+(\S+)\s+(\S+)\s+(\S+)"
        row = re.search(pattern, text)
        if not row:
            raise ConsoleError(f"{role} 未回读到接口 {name}")
        address, physical, protocol = row.groups()
        if allow_blank and address in ("unassigned", f"{ip}/24"):
            continue
        if address != f"{ip}/24" or (physical, protocol) != ("up", "up"):
            raise ConsoleError(f"{role} {name} 当前 {address} {physical}/{protocol}，预期 {ip}/24 up/up")


def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def collect_routers(package, expected_pid):
    verify_console_owner(expected_pid)
    state = {}
    with ExitStack() as stack:
        consoles = {}
        for role, port in zip(ROUTERS, PORTS):
            sock = vrp_connection(stack, port)
            log = stack.enter_context((package / f"{role}-console.txt").open("a", encoding="utf-8"))
            wait_for_router_prompt(sock, role, log)
            interfaces = lab.query(sock, "display ip interface brief", log)
            check_interfaces(interfaces, role, allow_blank=True)
            consoles[role] = (sock, log)

        for role, (sock, log) in consoles.items():
            for line in lab.router_commands(role):
                lab.query(sock, line, log)
            brief = lab.query(sock, "display ip interface brief", log)
            check_interfaces(brief, role)
            (package / f"{role}-interfaces.txt").write_text(brief + "\n", encoding="utf-8")
            print(f"{role} 接口已回读，地址与工程一致。", flush=True)

        print("正在等待 RIPv2 学到远端路由。", flush=True)
        pending = list(ROUTERS)
        deadline = time.monotonic() + 100
        while pending and time.monotonic() < deadline:
            for role in tuple(pending):
                sock, log = consoles[role]
                result = lab.query(sock, "display ip routing-table", log)
                (package / f"{role}-routing-table.txt").write_text(result + "\n", encoding="utf-8")
                observed = lab.observed_rip_routes(result, role)
                expected = lab.RIP_ROUTES[role]
                state[role] = {"rip_routes": observed, "expected": expected}
                save_json(package / "router-results.json", state)
                if observed == expected:
                    pending.remove(role)
                    print(f"{role} RIP 下一跳已核对。", flush=True)
            if pending:
                time.sleep(3)

    if pending:
        raise RuntimeError("RIP 尚未核对通过：" + "、".join(sorted(pending)))
    return state


def save_vrp(sock, log):
    sock.sendall(b"save vrpcfg.zip\r")
    chunks = []
    for _ in range(3):
        try:
            chunks.append(read_prompt(sock, 35))
            break
        except ConsoleError as exc:
            chunks.append(exc.partial)
            if not re.search(r"(?is)(?:continue|save|overwrite).{0,180}\[\s*y\s*/\s*n\s*\]\s*:?\s*$", exc.partial):
                raise
            sock.sendall(b"y\r")
    text = "\n".join(chunks)
    log.write("\n>>> save\n" + text + "\n")
    log.flush()
    return bool(re.search(r"(?i)\bsuccess(?:fully)?\b", text))


def persist_routers(package, pid):
    verify_console_owner(pid)
    state_file = package / "router-results.json"
    state = json.loads(state_file.read_text(encoding="utf-8"))
    for role, port in zip(ROUTERS, PORTS):
        with ExitStack() as stack:
            sock = vrp_connection(stack, port)
            log = stack.enter_context((package / f"{role}-console.txt").open("a", encoding="utf-8"))
            if not lab.query(sock, "", log).rstrip().endswith(f"<{role}>"):
                raise RuntimeError(f"{role} 不在用户视图")
            check_interfaces(lab.query(sock, "display ip interface brief", log), role)
            save_vrp(sock, log)
            saved = lab.query(sock, "display saved-configuration", log)
            (package / f"{role}-saved-configuration.txt").write_text(saved + "\n", encoding="utf-8")
            state.setdefault(role, {})["saved"] = bool(re.search(r"(?im)^\s*version\s+2\s*$", saved) and all(
                re.search(rf"(?im)^\s*ip address {re.escape(ip)} {re.escape(lab.MASK)}\s*$", saved)
                for ip in lab.ROUTER_IPS[role].values()
            ))
            save_json(state_file, state)
            print(f"{role} 启动配置回读：" + ("通过" if state[role]["saved"] else "待核对"), flush=True)
    return all(state[role]["saved"] for role in ROUTERS)
