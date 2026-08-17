"""将综合实验窗口绑定到选中的 eNSP 工程和进程。"""

import ctypes as C
from ctypes import wintypes as W
import json
import re
from pathlib import Path
import subprocess
import sys

import comprehensive_lab as lab
from pc_console import Win32Native
from server_session import ServerWindow, control


PROCESS_IMAGES = {"Server": "eNSP_PCServer.exe", "Client": "eNSP_PCClient.exe"}


def powershell_json(expression):
    command = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + expression
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, check=True, timeout=20, creationflags=0x08000000,
    )
    return json.loads(result.stdout.decode("utf-8-sig").strip() or "null")


def project_frame(project, pid):
    native = Win32Native(pid)
    if Path(native.process_image()).name.casefold() != "ensp_client.exe":
        raise RuntimeError("目标进程不是 eNSP_Client。")
    line = powershell_json(
        f"Get-CimInstance Win32_Process -Filter 'ProcessId={pid:d}' | "
        "Select-Object -ExpandProperty CommandLine | ConvertTo-Json -Compress"
    )
    argument = rf'(?i)(?:^|[ \t"]){re.escape(str(project))}(?=$|[ \t"])'
    if not isinstance(line, str) or not re.search(argument, line):
        raise RuntimeError("请通过 .topo 文件打开所选工程，当前 eNSP 进程尚未与这个路径绑定。")
    frames = [window for window in native.windows()
              if not window.parent and window.visible and window.title == "eNSP_Client"]
    if len(frames) != 1:
        raise RuntimeError("未唯一识别当前工程的 eNSP 主窗口。")
    return native, frames[0]


def process_children(pid):
    result = powershell_json(
        f"Get-CimInstance Win32_Process -Filter 'ParentProcessId={pid:d}' | "
        "Select-Object Name,ProcessId | ConvertTo-Json -Compress"
    )
    if result is None:
        return []
    return result if isinstance(result, list) else [result]


def child_device(pid, role):
    model = lab.POSITIONS[role][0]
    executable = PROCESS_IMAGES[model]
    install_path = Path(Win32Native(pid).process_image()).parent
    expected_path = install_path / "plugin" / "pc_client_server" / executable
    matches = []
    for child in process_children(pid):
        if child["Name"].casefold() != executable.casefold():
            continue
        window = ServerWindow(child["ProcessId"])
        if Path(window.process_image()).resolve() != expected_path.resolve():
            continue
        controls = window.windows()
        roots = [item for item in controls
                 if not item.parent and item.visible and item.title == role and item.class_name == "#32770"]
        for root in roots:
            address = window.ipv4(controls, control(controls, "SysIPAddress32", 1004))
            if address != lab.ENDPOINTS[role][0]:
                raise RuntimeError(f"{role} 实际 IPv4 与所选综合实验不符。")
            matches.append((window, controls, root))
    if len(matches) != 1:
        raise RuntimeError(f"请打开所选工程中唯一可见的 {role} 设备窗口。")
    return matches[0]


def native_pixels(controller, pid, handle, output):
    from PIL import Image
    import win32gui
    import win32ui

    native = Win32Native(pid)
    controller_image = Path(Win32Native(controller).process_image()).resolve()
    process = Path(native.process_image()).resolve()
    allowed = {controller_image} if pid == controller else {
        controller_image.parent / "plugin" / "pc_client_server" / image for image in PROCESS_IMAGES.values()
    }
    child_ids = {item["ProcessId"] for item in process_children(controller)} if pid != controller else {controller}
    if (controller_image.name.casefold() != "ensp_client.exe" or pid not in child_ids or process not in allowed
            or native.pid_of(handle) != pid
            or not output.resolve().is_relative_to((lab.ROOT / "figure").resolve())):
        raise RuntimeError("截图目标不属于所选 eNSP 工程。")
    left, top, right, bottom = win32gui.GetWindowRect(handle)
    width, height = right - left, bottom - top
    if not 100 <= width <= 8192 or not 100 <= height <= 8192:
        raise RuntimeError("eNSP 窗口尺寸不可用")
    raw_dc = win32gui.GetWindowDC(handle)
    source = win32ui.CreateDCFromHandle(raw_dc)
    memory = source.CreateCompatibleDC()
    bitmap = win32ui.CreateBitmap()
    bitmap.CreateCompatibleBitmap(source, width, height)
    memory.SelectObject(bitmap)
    try:
        printer = native.u.PrintWindow
        printer.argtypes = (W.HWND, W.HDC, W.UINT)
        printer.restype = W.BOOL
        if not printer(handle, memory.GetSafeHdc(), 2):
            raise RuntimeError("eNSP 未提供截图像素")
        picture = Image.frombuffer("RGB", (width, height), bitmap.GetBitmapBits(True), "raw", "BGRX", 0, 1)
        if all(lo == hi for lo, hi in picture.getextrema()):
            raise RuntimeError("eNSP 窗口截图为单色")
        with output.open("xb") as target:
            picture.save(target, "PNG")
    finally:
        memory.DeleteDC()
        win32gui.DeleteObject(bitmap.GetHandle())
        win32gui.ReleaseDC(handle, raw_dc)


def capture_native(controller, native, handle, output):
    if native.pid_of(handle) != native.pid or not output.resolve().is_relative_to((lab.ROOT / "figure").resolve()):
        raise RuntimeError("截图窗口或保存目录与本轮不符。")
    result = subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()), str(controller),
         str(native.pid), str(handle), str(output)],
        capture_output=True, timeout=10, check=False, creationflags=0x08000000,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.decode("utf-8", errors="replace").strip())


def record_photo(controller, native, handle, output, package):
    if output.exists():
        return
    try:
        capture_native(controller, native, handle, output)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        with (package / "screenshot-diagnostics.txt").open("a", encoding="utf-8") as log:
            log.write(f"{output.name}  {exc}\n")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 5:
            raise ValueError("需要控制进程、截图进程、窗口句柄及目标文件。")
        controller, pid, handle = map(int, sys.argv[1:4])
        native_pixels(controller, pid, handle, Path(sys.argv[4]))
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        sys.exit(str(exc))
