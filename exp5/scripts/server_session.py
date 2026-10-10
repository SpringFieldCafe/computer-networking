"""Identify the eNSP-native service windows for the selected experiment."""

import ctypes as C
from ctypes import wintypes as W
from ipaddress import IPv4Address
import json
from pathlib import Path
import subprocess

import transport_lab as lab
from pc_console import Win32Native


def control(windows, kind, number, parent=None):
    matches = [item for item in windows if item.class_name == kind and item.control_id == number
               and (parent is None or item.parent == parent)]
    if len(matches) != 1:
        raise RuntimeError("eNSP 服务窗口的控件与当前版本不符。")
    return matches[0]


class ServerWindow(Win32Native):
    def __init__(self, pid):
        super().__init__(pid)
        self.u.GetWindowRect.argtypes = [W.HWND, C.POINTER(W.RECT)]
        self.u.GetWindowRect.restype = W.BOOL

    def ipv4(self, windows, widget):
        def left(item):
            bounds = W.RECT()
            if not self.u.GetWindowRect(item.hwnd, C.byref(bounds)):
                raise RuntimeError("eNSP 地址控件已关闭。")
            return bounds.left

        fields = [item for item in windows if item.parent == widget.hwnd and item.class_name == "Edit"]
        address = ".".join(self.text(item.hwnd) for item in sorted(fields, key=left))
        return str(IPv4Address(address))


def discover_servers(controller):
    parent = Path(Win32Native(controller).process_image()).parent
    executable = parent / "plugin" / "pc_client_server" / "eNSP_PCServer.exe"
    query = (f'Get-CimInstance Win32_Process -Filter "Name=\'eNSP_PCServer.exe\' AND ParentProcessId={int(controller)}" '
             '| Select-Object -ExpandProperty ProcessId | ConvertTo-Json -Compress')
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
                            capture_output=True, timeout=20, check=True, creationflags=0x08000000)
    pids = json.loads(result.stdout.decode("utf-8-sig").strip() or "[]")
    pids = [pids] if isinstance(pids, int) else pids
    servers = {}
    for pid in pids:
        server = ServerWindow(pid)
        if Path(server.process_image()) != executable:
            continue
        windows = server.windows()
        for role in ("DNS", "WWW", "FTP"):
            if not any(w.class_name == "#32770" and w.title == role and not w.parent for w in windows):
                continue
            if role in servers or server.ipv4(windows, control(windows, "SysIPAddress32", 1004)) != lab.APP_IP[role]:
                raise RuntimeError(f"eNSP 的 {role} 窗口与当前实验五工程不符。")
            servers[role] = (server, windows)
    missing = [role for role in ("DNS", "WWW", "FTP") if role not in servers]
    if missing:
        raise RuntimeError(f"在当前 eNSP 工程中未找到已启动的 {'、'.join(missing)} 设备。")
    return servers
