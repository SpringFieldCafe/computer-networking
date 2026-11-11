"""实验五助手：通过 eNSP Console 实测 Telnet，归档三条链路并填写报告。"""

import argparse
from datetime import datetime
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import report_evidence as evidence
import resume_capture
import server_session
import telnet_session
import transport_lab as lab
from capture_workflow import CaptureError, CaptureSession
from launch_assistant import needs_elevation, process_elevated, start_elevated


RUN_ERRORS = (RuntimeError, OSError, ValueError, subprocess.SubprocessError, EOFError, ET.ParseError)
PROJECT_NAME = "实验5-运输层及应用层.topo"
HANDOFF_EXIT_CODE = 10


def load_project(selected):
    directory = (lab.LOCAL / "topology").resolve()
    if selected is None:
        projects = sorted(directory.glob(f"*/{PROJECT_NAME}"))
        if not projects:
            raise ValueError("请先用 transport_lab.py prepare 准备实验五工程。")
        selected = projects[-1]
    project = Path(selected).resolve()
    if not project.is_relative_to(directory):
        raise ValueError("请选择 exp5/local/topology 下的实验五工程。")
    topo = lab.read_topology(project)
    lab.validate_topology(topo)
    return project, topo


def capture_links(topo):
    devices = {node.get("name"): node.get("id") for node in topo.findall("./devices/dev")}
    labels = {"R1": "telnet", "PC1": "dns", "Client": "client"}
    return {
        evidence.CAPTURE_LINKS[labels[source]]: {"endpoints": [
            {"device_id": devices[source], "port_index": a},
            {"device_id": devices[target], "port_index": b},
        ]}
        for source, a, target, b in lab.LINKS if source in labels
    }


def show_check(project):
    files, missing = evidence.collect_files(project)
    print(f"运行工程 {project}\n拓扑已通过静态检查。")
    print(f"本地操作清单 {lab.LOCAL / '操作清单.md'}")
    print(f"截图保存目录 {lab.figure_directory(project.parent)}")
    print(f"下载保存目录 {project.parent / 'downloads'}")
    for name, title in evidence.FIGURES.items():
        print(f"  {name}.png  {title}")
    print(f"已找到 {len(files)} 项文件（含拓扑和服务端测试文件）。")
    if missing:
        print("待补材料")
        for item in missing:
            print(f"  {item}")


def export_captures(session, baseline, bundle):
    snapshot = session.export_phase("实验五", baseline)
    files = {}
    for key, link in evidence.CAPTURE_LINKS.items():
        window = snapshot["capture_evidence"].get(link)
        if not window or not window["frame_count"]:
            continue
        source = Path(window["window_path"])
        target = bundle / "captures" / (key + source.suffix)
        if any(target.with_suffix(suffix).exists() for suffix in evidence.CAPTURE_SUFFIXES):
            files[key] = source
            continue
        try:
            with source.open("rb") as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        except FileExistsError:
            files[key] = source
        else:
            files[key] = target
    print(f"原包与分段抓包记录 {snapshot['output_dir']}", flush=True)
    for item in snapshot["missing"]:
        print(f"抓包待核 {item['link']}，{item['reason']}", flush=True)
    return files


def confirm(message):
    if input(message + "\n按 Enter 确认，输入文字可结束当前操作。").strip():
        raise RuntimeError("当前操作已结束。")


def confirm_console(project, args, *, resuming=False):
    confirmed_pid = args.confirmed_console_pid
    if confirmed_pid is None and not resuming:
        print(f"请在 eNSP 打开 {project}，启动 R1、R2 及应用网的全部设备。", flush=True)
        confirm("请确认打开的是上述工程且设备已启动。")
    controller = telnet_session.console_pid()
    elevated = process_elevated()
    if confirmed_pid is not None:
        if controller != confirmed_pid:
            raise RuntimeError("确认权限期间 eNSP 进程已变化，请重新启动助手并核对工程。")
        if elevated is not True:
            raise RuntimeError("管理员窗口的权限未生效，请重新启动助手并确认 Windows 权限提示。")
    elif needs_elevation(elevated, [process_elevated(controller)]):
        command = ["-B", "-X", "utf8", str(Path(__file__).resolve()), args.action, "--project", str(project),
                   "--confirmed-console-pid", str(controller)]
        if args.tshark is not None:
            command.extend(("--tshark", args.tshark))
        if args.stream is not None:
            command.extend(("--stream", str(args.stream)))
        if args.archive_only:
            command.append("--archive-only")
        print("eNSP 正以管理员身份运行。请确认 Windows 权限提示，然后在新窗口继续。", flush=True)
        if not start_elevated(command, cwd=Path.cwd()):
            raise RuntimeError("Windows 未启动管理员助手，请重新启动并确认权限提示。")
        return None
    return controller


def run_live(project, topo, args):
    bundle = project.parent
    package = bundle / "records"
    telnet_log = package / "telnet-console.txt"
    links = capture_links(topo)
    baseline = resume_capture.read_checkpoint(bundle, links)
    resuming = baseline is not None
    if not resuming and (telnet_log.exists() or any((bundle / "captures").glob("*.pcap*"))
                         or any((bundle / "captures").glob("*.cap"))):
        raise ValueError("该批次已有实测材料，原抓包起点不可用。请用第 3 项归档已有文件。")

    controller = confirm_console(project, args, resuming=resuming)
    if controller is None:
        return HANDOFF_EXIT_CODE

    evidence.ignored_output(package)
    evidence.ignored_output(bundle / "captures")
    package.mkdir(parents=True, exist_ok=True)
    (bundle / "captures").mkdir(exist_ok=True)
    figures = lab.figure_directory(bundle)
    figures.mkdir(parents=True, exist_ok=True)
    detector = CaptureSession(tuple(links), {}, package / "capture",
                              link_metadata=links, require_active=True, controller_pid=controller)
    if resuming:
        bindings = resume_capture.bind_existing(detector, baseline)
        for link, source in bindings.items():
            print(f"已自动接入 {link}（dumpcap PID {source['pid']}）。", flush=True)
        print("已读取本轮原抓包起点，继续使用三个正在运行的 Wireshark 窗口。", flush=True)
    else:
        print("按提示逐条开启数据抓包，也可以选择已开启的正确链路。保持三个捕获窗口运行。", flush=True)
        discovery = detector.enroll_missing(timeout=None, progress=lambda line: print(line, flush=True),
                                            input_fn=input)
        if discovery["status"] != "ready":
            raise CaptureError("抓包尚未绑定齐全，请按窗口名核对链路。")
        detector.mapping = {item["link"]: item for item in discovery["captures"]}
        baseline = detector.checkpoint(resume_capture.CHECKPOINT_LABEL)
        if baseline["status"] != "ready":
            raise CaptureError("抓包起点尚未建立，请核对各窗口的记录。")

    captures = {}
    try:
        if resuming and telnet_log.is_file():
            print("继续使用已有 Telnet 回显与抓包，后续自动核对该轮数据。", flush=True)
        else:
            telnet_session.run(telnet_log, controller)
            print(f"请将上面的 Telnet 回显截图保存为 {figures / 'telnet.png'}。", flush=True)
            try:
                server_session.configure(bundle, controller)
            except RUN_ERRORS as exc:
                print(f"服务器步骤待补，{exc}\n可按操作清单完成这一步，再继续应用层验证。", file=sys.stderr)
        files, _ = evidence.collect_files(project)
        required = {"download.http", "download.ftp", *(f"figure.{key}" for key in evidence.FIGURES)}
        if resuming and required.issubset(files):
            print("现场截图和下载文件已齐，立即读取并归档本轮抓包。", flush=True)
        else:
            if resuming:
                print("按操作清单补齐下列材料，应用服务器待配置时可用第 4 项。")
            else:
                print("请完成 PC1 两次解析、HttpClient 获取和 FtpClient 下载。")
            if not {"download.ftp", "figure.ftp", "figure.dns-ftp"}.issubset(files):
                print("FTP 用 1.1.1.4:21 下载，模拟 DNS 另设 ftp.hubu.edu.cn → 1.1.1.4，两项分别截图记录。")
            for role, name in (("download.http", lab.HTTP_FILE), ("download.ftp", lab.FTP_FILE)):
                if role not in files:
                    print(f"  下载待补 {bundle / 'downloads' / name}")
            for key, title in evidence.FIGURES.items():
                if f"figure.{key}" not in files:
                    print(f"  截图待补 {figures / (key + '.png')}  {title}")
            confirm("材料保存完毕后确认，先保持 Wireshark 窗口运行。")
    finally:
        try:
            captures = export_captures(detector, baseline, bundle)
        except (CaptureError, OSError, subprocess.SubprocessError) as exc:
            print(f"抓包导出待处理，{exc}", file=sys.stderr)
    return collect_and_fill(project, args, captures=captures)


def collect_and_fill(project, args, *, captures=None):
    output, summary = evidence.collect(project, args.tshark, args.stream, captures=captures)
    print(f"已整理报告素材 {output}")
    if summary["missing"]:
        for issue in summary["missing"]:
            print(f"  待补 {issue}")
        return 1
    if args.archive_only:
        print("协议证据核验通过，Word 所需的表格与截图已归档。")
        return 0

    from fill_report import save_completed

    draft = lab.LOCAL / "实验五报告工作稿.docx"
    report = save_completed(draft, output, summary)
    print(f"Word 报告已填好并保存到 {report.parent}。请核对现场图片与分页后提交。")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("menu", "check", "run", "collect", "services"), default="menu")
    parser.add_argument("--project", type=Path, help="选择 exp5/local/topology 中的运行工程")
    parser.add_argument("--tshark", help="已有的 TShark 路径")
    parser.add_argument("--stream", type=int, help="有多次 Telnet 登录时，指定已核对的 TCP 流号")
    parser.add_argument("--archive-only", action="store_true", help="归档证据与数据表，留待之后填写 Word")
    parser.add_argument("--from-cmd", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--confirmed-console-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    pause_on_exit = args.confirmed_console_pid is not None or (args.from_cmd and args.action in ("run", "services"))
    try:
        project, topo = load_project(args.project)
        if args.action == "menu":
            print(f"实验五助手\n工程 {project}\n1 检查和查看存放位置\n2 引导实测并整理报告\n"
                  "3 归档已采材料并填写报告\n4 配置并启动 DNS、WWW、FTP\n0 退出")
            pending = bool(resume_capture.checkpoint_paths(project.parent))
            selected = input("选择操作（Enter 自动接续本轮）：" if pending else "选择操作：").strip()
            if pending and not selected:
                selected = "2"
            if selected == "0":
                return 0
            args.action = {"1": "check", "2": "run", "3": "collect", "4": "services"}.get(selected)
            if args.action is None:
                raise ValueError("请输入 0、1、2、3 或 4。")
        if args.action == "check":
            show_check(project)
            return 0
        if args.action == "services":
            controller = confirm_console(project, args)
            if controller is None:
                pause_on_exit = False
                return HANDOFF_EXIT_CODE if args.from_cmd else 0
            server_session.configure(project.parent, controller)
            return 0
        if args.action == "run":
            result = run_live(project, topo, args)
            if result == HANDOFF_EXIT_CODE:
                pause_on_exit = False
                return HANDOFF_EXIT_CODE if args.from_cmd else 0
            return result
        return collect_and_fill(project, args)
    except RUN_ERRORS as exc:
        print(f"实验五助手待处理，{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已停止当前步骤，本地已保存的记录保留。", file=sys.stderr)
        return 130
    finally:
        if pause_on_exit and sys.stdin.isatty():
            try:
                input("按 Enter 关闭助手。")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    sys.exit(main())
