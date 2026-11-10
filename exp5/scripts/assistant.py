"""检查实验五的运行工程并离线归档报告材料。"""

import argparse
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import report_evidence as evidence
import server_session
import telnet_session
import transport_lab as lab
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
    parser.add_argument("action", nargs="?", choices=("check", "collect", "services"), default="check")
    parser.add_argument("--project", type=Path, help="选择 exp5/local/topology 中的运行工程")
    parser.add_argument("--tshark", help="已有的 TShark 路径")
    parser.add_argument("--stream", type=int, help="有多次 Telnet 登录时，指定已核对的 TCP 流号")
    parser.add_argument("--archive-only", action="store_true", help="归档证据与数据表，留待之后填写 Word")
    parser.add_argument("--from-cmd", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--confirmed-console-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    pause_on_exit = args.confirmed_console_pid is not None or (args.from_cmd and args.action == 'services')
    try:
        project, _ = load_project(args.project)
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
