"""配置选中实验工程内 eNSP 原生 DNS、WWW 和 FTP 服务。"""

from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess
import time
from uuid import UUID

import transport_lab as lab
from pc_console import Win32Native


WM_SETTEXT, WM_COMMAND = 0x000C, 0x0111
IPM_SETADDRESS = 0x0465
LVM_GETITEMCOUNT = 0x1004
TVM_EXPAND, TVM_GETNEXTITEM, TVM_SELECTITEM, TVM_MAP_TO_ACCESS_ID = 0x1102, 0x110A, 0x110B, 0x112B
TREE_ROOT, TREE_NEXT, TREE_CHILD, TREE_SELECTION = 0, 1, 4, 9
TREE_EXPAND = 2
DNS_ENTRIES = {lab.DOMAIN: lab.APP_IP["WWW"], lab.FTP_DOMAIN: lab.APP_IP["FTP"]}


class VariantValue(C.Union):
    _fields_ = [("integer", W.LONG), ("pointer_pair", C.c_void_p * 2)]


class Variant(C.Structure):
    _anonymous_ = ("value",)
    _fields_ = [("kind", W.WORD), ("reserved", W.WORD * 3), ("value", VariantValue)]


class AccessibleItems:
    """通过系统 IAccessible 接口读取原生列表或目录树条目。"""

    def __init__(self, hwnd):
        access = C.WinDLL("oleacc").CreateStdAccessibleObject
        access.argtypes = [W.HWND, W.LONG, C.c_void_p, C.POINTER(C.c_void_p)]
        access.restype = W.LONG
        iid = (C.c_ubyte * 16).from_buffer_copy(UUID("618736e0-3c3d-11cf-810c-00aa00389b71").bytes_le)
        self.pointer = C.c_void_p()
        if access(hwnd, -4, iid, C.byref(self.pointer)) != 0 or not self.pointer:
            raise RuntimeError("读取 eNSP 目录或 DNS 列表失败。")
        self.vtable = C.cast(self.pointer, C.POINTER(C.POINTER(C.c_void_p))).contents
        self.free_text = C.WinDLL("oleaut32").SysFreeString
        self.free_text.argtypes = [C.c_void_p]
        self.free_text.restype = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        C.WINFUNCTYPE(W.ULONG, C.c_void_p)(self.vtable[2])(self.pointer)

    def text(self, index, method=10):
        child = Variant()
        child.kind, child.integer = 3, index  # VT_I4: 原生控件条目编号
        value = C.c_void_p()
        read = C.WINFUNCTYPE(W.LONG, C.c_void_p, Variant, C.POINTER(C.c_void_p))(self.vtable[method])
        status = read(self.pointer, child, C.byref(value))
        try:
            return C.wstring_at(value) if status == 0 and value else ""
        finally:
            self.free_text(value)


@contextmanager
def accessibility():
    ole = C.WinDLL("ole32")
    ole.CoInitializeEx.argtypes = [C.c_void_p, W.DWORD]
    ole.CoInitializeEx.restype = W.LONG
    status = ole.CoInitializeEx(None, 2)
    if status not in (0, 1):
        raise RuntimeError("无法初始化 Windows 控件的读取接口。")
    try:
        yield
    finally:
        ole.CoUninitialize()


def control(windows, kind, number, parent=None):
    matches = [item for item in windows if item.class_name == kind and item.control_id == number
               and (parent is None or item.parent == parent)]
    if len(matches) != 1:
        raise RuntimeError("eNSP 服务窗口的控件与当前版本不符。")
    return matches[0]


class ServerWindow(Win32Native):
    def __init__(self, pid):
        super().__init__(pid)
        self.u.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
        self.u.PostMessageW.restype = W.BOOL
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

    def set_text(self, item, value):
        buffer = C.create_unicode_buffer(value)
        if not self.send(item.hwnd, WM_SETTEXT, 0, C.addressof(buffer)) or self.text(item.hwnd) != value:
            raise RuntimeError("eNSP 设置项写入后回读不一致。")

    def click(self, button, *, parent=None, asynchronous=False):
        if self.pid_of(button.hwnd) != self.pid or not self.u.IsWindowEnabled(button.hwnd):
            raise RuntimeError("eNSP 按钮当前不可用，请检查设备状态。")
        target = button.parent if parent is None else parent
        if asynchronous:
            if self.pid_of(target) != self.pid or not self.u.PostMessageW(target, WM_COMMAND,
                                                                         button.control_id, button.hwnd):
                raise RuntimeError("无法向 eNSP 提交目录选择。")
        else:
            self.send(target, WM_COMMAND, button.control_id, button.hwnd)

    def verify_started(self, start, stop):
        if not self.u.IsWindowEnabled(stop.hwnd):
            self.click(start)
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if self.u.IsWindowEnabled(stop.hwnd) and not self.u.IsWindowEnabled(start.hwnd):
                return
            time.sleep(.10)
        raise RuntimeError("eNSP 服务启动后未显示运行状态。")

    def dns_rows(self, listing):
        rows = []
        with AccessibleItems(listing.hwnd) as items:
            for index in range(1, self.send(listing.hwnd, LVM_GETITEMCOUNT) + 1):
                domain = items.text(index).casefold().rstrip(".")
                address = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", items.text(index, method=12))
                if not domain or address is None:
                    raise RuntimeError("DNS 列表中有无法核对的记录。")
                rows.append((domain, address[0]))
        return rows

    def configure_dns(self, windows, *, entries=None):
        entries = DNS_ENTRIES if entries is None else entries
        listing = control(windows, "SysListView32", 1011)
        pane = listing.parent
        port = control(windows, "Edit", 1004, pane)
        start, stop = [control(windows, "Button", number, pane) for number in (1005, 1015)]
        if self.text(port.hwnd) != "53":
            if self.u.IsWindowEnabled(stop.hwnd):
                raise RuntimeError("DNS 已在其它端口运行，请先在 DNS 页停止后重试。")
            self.set_text(port, "53")
        rows = self.dns_rows(listing)
        for domain, expected in entries.items():
            addresses = {address for name, address in rows if name == domain}
            if addresses and addresses != {expected}:
                raise RuntimeError(f"DNS 中 {domain} 已有不同的地址，请在 DNS 页校正后重试。")
            if expected in addresses:
                continue
            hostname = control(windows, "Edit", 1000, pane)
            address = control(windows, "SysIPAddress32", 1002, pane)
            self.set_text(hostname, domain)
            self.send(address.hwnd, IPM_SETADDRESS, 0, int(IPv4Address(expected)))
            if self.ipv4(windows, address) != expected:
                raise RuntimeError(f"DNS 地址 {expected} 写入后回读不一致。")
            self.click(control(windows, "Button", 1006, pane))
            if (domain, expected) not in self.dns_rows(listing):
                raise RuntimeError(f"DNS 未保存 {domain} 对应的记录。")
        self.verify_started(start, stop)

    def tree_children(self, tree, item):
        self.send(tree, TVM_EXPAND, TREE_EXPAND, item)
        child = self.send(tree, TVM_GETNEXTITEM, TREE_CHILD, item)
        while child:
            yield child
            child = self.send(tree, TVM_GETNEXTITEM, TREE_NEXT, child)

    def find_folder(self, tree, path):
        current = self.send(tree, TVM_GETNEXTITEM, TREE_ROOT)
        desktop = Path.home() / "Desktop"
        with AccessibleItems(tree) as items:
            def label(item):
                return items.text(self.send(tree, TVM_MAP_TO_ACCESS_ID, item)).casefold()

            def select(parent, names):
                matches = [item for item in self.tree_children(tree, parent) if label(item) in names]
                if len(matches) != 1:
                    raise RuntimeError(f"eNSP 的目录选择器未唯一定位 {path}。")
                return matches[0]

            if not current:
                raise RuntimeError("eNSP 的目录选择器尚未显示目录树。")
            if path.is_relative_to(desktop) and label(current) in {"桌面", "desktop"}:
                parts = path.relative_to(desktop).parts
            else:
                computer = select(current, {"此电脑", "计算机", "我的电脑", "this pc", "computer", "my computer"})
                drive = path.drive.casefold()
                disks = [item for item in self.tree_children(tree, computer)
                         if label(item).endswith(f"({drive})") or label(item) == drive]
                if len(disks) != 1:
                    raise RuntimeError(f"eNSP 的目录选择器未显示驱动器 {path.drive}。")
                current, parts = disks[0], path.parts[1:]
            for part in parts:
                names = {part.casefold(), "用户"} if part.casefold() == "users" else {part.casefold()}
                current = select(current, names)
        return current

    def choose_folder(self, browse, root, folder):
        existing = {item.hwnd for item in self.windows()}
        self.click(browse, asynchronous=True)
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            windows = self.windows()
            trees = [item for item in windows if item.hwnd not in existing
                     and item.class_name == "SysTreeView32" and item.control_id == 14145]
            if len(trees) == 1:
                break
            time.sleep(.10)
        else:
            raise RuntimeError("eNSP 的文件夹选择窗口未就绪。")
        tree, = trees
        dialog = tree.parent
        try:
            selected = self.find_folder(tree.hwnd, folder)
            self.send(tree.hwnd, TVM_SELECTITEM, TREE_SELECTION, selected)
            self.click(control(windows, "Button", 1, dialog), asynchronous=True)
            deadline = time.monotonic() + 6
            while self.u.IsWindow(dialog) and time.monotonic() < deadline:
                time.sleep(.10)
            if self.u.IsWindow(dialog) or Path(self.text(root.hwnd)) != folder:
                raise RuntimeError(f"eNSP 未确认文件根目录 {folder}。")
        finally:
            if self.u.IsWindow(dialog):
                cancel = control(windows, "Button", 2, dialog)
                if self.u.IsWindowEnabled(cancel.hwnd):
                    self.click(cancel, asynchronous=True)

    def configure_files(self, windows, folder, expected_port, *, tree_id, port_id, root_id, browse_id,
                        start_id, stop_id):
        pane = control(windows, "SysTreeView32", tree_id).parent
        port, root = [control(windows, "Edit", number, pane) for number in (port_id, root_id)]
        start, stop = [control(windows, "Button", number, pane) for number in (start_id, stop_id)]
        correct_port = self.text(port.hwnd) == expected_port
        correct_folder = Path(self.text(root.hwnd)) == folder
        if self.u.IsWindowEnabled(stop.hwnd) and not (correct_port and correct_folder):
            raise RuntimeError("服务已在其他端口或目录运行，请先在服务器页停止后重试。")
        if not correct_port:
            self.set_text(port, expected_port)
        if not correct_folder:
            self.choose_folder(control(windows, "Button", browse_id, pane), root, folder)
        self.verify_started(start, stop)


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


def configure(bundle, controller):
    bundle = bundle.resolve()
    www, ftp = (bundle / "www").resolve(), (bundle / "ftp").resolve()
    if not all(folder.is_relative_to(bundle) for folder in (www, ftp)):
        raise ValueError("服务文件根目录必须属于本轮实验工程。")
    if not (www / lab.HTTP_FILE).is_file() or not (ftp / lab.FTP_FILE).is_file():
        raise ValueError("本轮缺少 WWW 或 FTP 服务文件，请核对运行工程。")
    servers = discover_servers(controller)
    with accessibility():
        server, windows = servers["DNS"]
        server.configure_dns(windows)
        print("DNS 已启动，已核对 WWW 和 FTP 的两条域名记录。", flush=True)
        server, windows = servers["WWW"]
        server.configure_files(windows, www, "80", tree_id=3006, port_id=3013, root_id=3004,
                               browse_id=3005, start_id=3007, stop_id=3012)
        print(f"WWW 已启动，文件根目录 {www}", flush=True)
        server, windows = servers["FTP"]
        server.configure_files(windows, ftp, "21", tree_id=1007, port_id=1004, root_id=1002,
                               browse_id=1003, start_id=1006, stop_id=3000)
        print(f"FTP 已启动，文件根目录 {ftp}", flush=True)
