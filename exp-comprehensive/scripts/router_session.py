"""核对综合实验的 Console 和路由接口。"""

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
