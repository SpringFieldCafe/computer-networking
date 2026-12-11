"""经本机 eNSP Console 配置 R1/R2，并记录模拟 Telnet 会话。"""

from pathlib import Path
import re
import secrets
import socket
import time

import transport_lab as lab
from collect_switches import ConsoleError, console_owners, read_prompt
from rip_lab import ERROR


ROUTERS = ("R1", "R2")
USER_VIEW = re.compile(r"(?m)^<[^<>\r\n]+>\s*$")
USERNAME = re.compile(r"(?i)username\s*:\s*$")
PASSWORD = re.compile(r"(?i)password\s*:\s*$")


def console_pid():
    owners = console_owners([lab.CONSOLES[name] for name in ROUTERS])
    return owners[0]["PID"]


def redact(text, credentials):
    for value, placeholder in zip(credentials, ("[登录名]", "[口令]")):
        text = text.replace(value, placeholder)
    return text


def exchange(sock, command, label, log, credentials, expected=None, *, timeout=20):
    log.write(f"\n>>> {label}\n")
    sock.sendall(command.encode("ascii") + b"\r\n")
    error = None
    try:
        response = read_prompt(sock, timeout)
    except ConsoleError as exc:
        response, error = exc.partial, exc
    matches = expected is not None and expected.search(response.rstrip())
    log.write(redact(response, credentials) + "\n")
    log.flush()
    prompt_failed = (error is not None or expected is not None) and not matches
    if prompt_failed or ERROR.search(response):
        detail = f"（{error}）" if prompt_failed and error is not None else ""
        raise RuntimeError(f"{label} 未得到预期的设备回读{detail}。Console 记录 {log.name}。") from None
    return response


def verify_interface(sock, name, log, credentials):
    """等待课件规定的 IPv4 /8 和接口物理、协议状态同时就绪。"""
    address = lab.ROUTER_IP[name]
    expected = re.compile(rf"(?mi)^\s*{re.escape(lab.ETH0)}\s+{re.escape(address)}/8\s+up\s+up\b")
    deadline = time.monotonic() + 35
    while True:
        text = exchange(sock, "display ip interface brief", f"{name} 核对接口", log, credentials)
        if expected.search(text):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"等待 {name} 的 {lab.ETH0} 回读 {address}/8 和 up/up 超时。Console 记录 {log.name}。")
        time.sleep(1)


def run(output, expected_pid):
    """在已选定并启动的模拟工程中配置路由器，完成一次有数据交互的 Telnet 登录。"""
    if console_pid() != expected_pid:
        raise RuntimeError("eNSP Console 进程已变化，请重新核对选定工程。")
    credentials = lab.read_telnet_credentials(lab.LOCAL / "telnet.json")
    if credentials is None:
        credentials = ("lab5" + secrets.token_hex(3), "Lab5" + secrets.token_hex(5))
    output = Path(output)
    with output.open("x", encoding="utf-8", newline="\n") as log, \
            socket.create_connection(("127.0.0.1", lab.CONSOLES["R1"]), timeout=3) as r1, \
            socket.create_connection(("127.0.0.1", lab.CONSOLES["R2"]), timeout=3) as r2:
        for name, sock in (("R1", r1), ("R2", r2)):
            sock.settimeout(0.5)
            exchange(sock, "", f"{name} 进入用户视图", log, credentials, USER_VIEW)

        for name, sock in (("R2", r2), ("R1", r1)):
            for command in lab.router_commands(name, credentials):
                label = f"{name} 设置本地 Telnet 账户" if command.startswith("local-user ") else f"{name} {command}"
                exchange(sock, command, label, log, credentials)
        for name, sock in (("R1", r1), ("R2", r2)):
            verify_interface(sock, name, log, credentials)

        address = lab.ROUTER_IP["R2"]
        remote_prompt = re.compile(r"(?m)^<R2>\s*$")
        exchange(r1, f"telnet {address}", "R1 发起 Telnet", log, credentials, USERNAME)
        exchange(r1, credentials[0], "输入实验登录名", log, credentials, PASSWORD)
        exchange(r1, credentials[1], "输入实验口令", log, credentials, remote_prompt)
        result = exchange(r1, "display clock", "R2 回读时间", log, credentials, remote_prompt)
        exchange(r1, "display ip interface brief", "R2 回读接口", log, credentials, remote_prompt)
        print(f"R1 已通过 Telnet 登录 R2（{address}:23）。\n{redact(result.strip(), credentials)}", flush=True)
        exchange(r1, "quit", "退出 Telnet", log, credentials, re.compile(r"(?m)^<R1>\s*$"))
