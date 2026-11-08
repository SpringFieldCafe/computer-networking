"""检查实验五的运行工程并离线归档报告材料。"""

import argparse
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import report_evidence as evidence
import transport_lab as lab


RUN_ERRORS = (RuntimeError, OSError, ValueError, subprocess.SubprocessError, EOFError, ET.ParseError)
PROJECT_NAME = "实验5-运输层及应用层.topo"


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
    parser.add_argument("action", nargs="?", choices=("check", "collect"), default="check")
    parser.add_argument("--project", type=Path, help="选择 exp5/local/topology 中的运行工程")
    parser.add_argument("--tshark", help="已有的 TShark 路径")
    parser.add_argument("--stream", type=int, help="有多次 Telnet 登录时，指定已核对的 TCP 流号")
    parser.add_argument("--archive-only", action="store_true", help="归档证据与数据表，留待之后填写 Word")
    args = parser.parse_args(argv)
    try:
        project, _ = load_project(args.project)
        if args.action == "check":
            show_check(project)
            return 0
        return collect_and_fill(project, args)
    except RUN_ERRORS as exc:
        print(f"实验五助手待处理，{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
