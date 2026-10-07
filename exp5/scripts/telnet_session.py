"""经本机 eNSP Console 配置 R1/R2，并记录模拟 Telnet 会话。"""


import transport_lab as lab
from collect_switches import ConsoleError, console_owners, read_prompt
from rip_lab import ERROR


ROUTERS = ("R1", "R2")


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
