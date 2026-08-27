"""综合实验 eNSP 助手。"""

import argparse
from datetime import datetime
from pathlib import Path
import subprocess
import sys
from xml.etree.ElementTree import ParseError

import comprehensive_lab as lab
import evidence
from launch_assistant import ensp_pids, process_elevated
from native_windows import project_frame, record_photo
import router_session
import station_session


def saved_batches(project):
    records = (project.parent / "records").resolve()
    return sorted((path for path in records.iterdir() if path.is_dir() and path.resolve().parent == records),
                  reverse=True) if records.is_dir() else []


def select_batch(project, specified):
    if specified is not None:
        return evidence.checked_batch(project, specified)
    batches = saved_batches(project)
    if not batches:
        raise ValueError("所选工程还没有本地采集记录。")
    return evidence.checked_batch(project, batches[0])


def new_batch(project):
    stamp = datetime.now().strftime("capture-%Y%m%d-%H%M%S-%f")
    return evidence.checked_batch(project, project.parent / "records" / stamp)


def pending_download(project):
    for package in saved_batches(project):
        response = evidence.read_json(package / "http-result.json", {})
        if response.get("http_200") is True and response.get("verified") is not True:
            return evidence.checked_batch(project, package)
    raise ValueError("所选工程没有等待核对的 HTTP 下载记录。")


def controller_pid(project, selected):
    if sys.platform != "win32":
        raise RuntimeError("访问 eNSP 原生设备须在 Windows 上运行。")
    if selected is None:
        pids = ensp_pids()
        if len(pids) != 1:
            raise RuntimeError("请打开所选项目对应的 eNSP 或提供该进程的 --pid。")
        selected = pids[0]
    return selected, project_frame(project, selected)


def collect_live(args, project):
    if args.action == "finish":
        package = (select_batch(project, args.records) if args.records is not None else pending_download(project))
        station_session.finish_download(project, package)
        return 0

    pid, (native, frame) = controller_pid(project, args.pid)
    if process_elevated(pid) and not process_elevated():
        raise RuntimeError("eNSP 正以管理员身份运行，请匹配采集窗口的权限。")
    if args.records is None and args.action in ("run", "routers"):
        package = new_batch(project)
    else:
        package = select_batch(project, args.records)
    if args.action in ("run", "routers") and (package / "router-results.json").exists():
        raise ValueError("该批次已有路由实测记录，请另建批次或使用其余分阶段命令。")
    package.mkdir(parents=True, exist_ok=True)
    figures = lab.figure_directory(package)
    figures.mkdir(parents=True, exist_ok=True)
    print(f"本轮记录 {package}\n截图 {figures}", flush=True)
    if args.action == "save-routers":
        router_session.persist_routers(package, pid)
        return 0
    record_photo(pid, native, frame.hwnd, figures / "topology.png", package)
    if args.action in ("run", "routers"):
        router_session.collect_routers(package, pid)
    if args.action in ("run", "stations"):
        failures = []
        for label, operation in (
            ("DNS 与 WWW", station_session.setup_services), ("Client1 ping", station_session.collect_client),
            ("Client2 HTTP", station_session.http_client),
        ):
            try:
                operation(project, pid, package, figures)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                failures.append(f"{label}，{exc}")
        if failures:
            router_session.save_json(package / "station-pending.json", failures)
            raise RuntimeError("\n".join(failures))
    return 0


def show_check(project):
    print(f"工程 {project}\n拓扑和终端参数已核对。")
    print(f"本地记录 {project.parent / 'records'}")
    print(f"下载位置 {project.parent / 'downloads' / lab.HTTP_FILE}")
    print(f"截图位置 {lab.figure_directory(project.parent)}")


def verify(project, package):
    result = evidence.summarize(project, package)
    for wanted in result["pending"]:
        print(f"待补 {wanted}")
    if result["pending"]:
        return 1
    print("RIPv2、Client1 应答、DNS、WWW 和 Client2 下载已通过同批核验。")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("check", "verify", "run", "routers", "stations", "save-routers", "finish"), default="check")
    parser.add_argument("--project", type=Path)
    parser.add_argument("--records", type=Path)
    parser.add_argument("--pid", type=int)
    args = parser.parse_args(argv)
    try:
        project = lab.local_project(args.project)
        if args.action == "check":
            show_check(project)
            return 0
        if args.action == "verify":
            return verify(project, select_batch(project, args.records))
        return collect_live(args, project)
    except (OSError, ValueError, RuntimeError, ParseError, subprocess.SubprocessError) as exc:
        print(f"综合实验操作待处理，{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
