"""综合实验 eNSP 助手。"""

import argparse
from pathlib import Path
import sys
from xml.etree.ElementTree import ParseError

import comprehensive_lab as lab
import evidence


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
    parser.add_argument("action", nargs="?", choices=("check", "verify"), default="check")
    parser.add_argument("--project", type=Path)
    parser.add_argument("--records", type=Path)
    args = parser.parse_args(argv)
    try:
        project = lab.local_project(args.project)
        if args.action == "check":
            show_check(project)
            return 0
        return verify(project, select_batch(project, args.records))
    except (OSError, ValueError, RuntimeError, ParseError) as exc:
        print(f"综合实验操作待处理，{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
