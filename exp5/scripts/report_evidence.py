"""Select evidence files from a single experiment batch."""

import json
from pathlib import Path

import transport_lab as lab
from capture_workflow import sha256


CAPTURE_LINKS = {"telnet": "R1–R2", "dns": "PC1–LSW1", "client": "Client–LSW1"}
FIGURES = {
    "topology": "实验拓扑",
    "telnet": "Telnet 登录和远端命令回显",
    "dns-www": "www.hubu.edu.cn 解析结果",
    "dns-ftp": "ftp.hubu.edu.cn 解析结果",
    "http": "HTTP 200 和网页获取结果",
    "ftp": "FTP 下载结果",
}
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".bmp")


def latest_exported_captures(bundle):
    """离线归档沿用最近一套已导出的三链路窗口。"""
    bundle_root = bundle.resolve()
    summaries = (bundle / "records" / "capture").glob("实验五-*/capture-summary.json")
    for path in sorted(summaries, key=lambda item: item.stat().st_mtime_ns, reverse=True):
        try:
            snapshot = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        windows = snapshot.get("capture_evidence", {})
        if not all(windows.get(link, {}).get("frame_count") for link in CAPTURE_LINKS.values()):
            continue
        files = {}
        for role, link in CAPTURE_LINKS.items():
            window = windows[link]
            source = path.parent / Path(window["window_path"]).name
            if (source.resolve().parent != path.parent.resolve()
                    or not source.resolve().is_relative_to(bundle_root) or not source.is_file()
                    or sha256(source.read_bytes()) != window["window_sha256"]):
                raise ValueError(f"本轮已导出的 {link} 抓包与记录不符，{source}。")
            files[role] = source
        return files
    return None


def collect_files(project, *, captures=None):
    bundle = project.parent
    bundle_root = bundle.resolve()
    figures = lab.figure_directory(bundle)
    if captures is None:
        captures = latest_exported_captures(bundle)
    specs = {
        **{f"capture.{key}": ("captures", key, CAPTURE_SUFFIXES, f"{link} 抓包")
           for key, link in CAPTURE_LINKS.items()},
        **{f"figure.{key}": ("figure", key, IMAGE_SUFFIXES, title)
           for key, title in FIGURES.items()},
        "download.http": ("downloads", Path(lab.HTTP_FILE).stem, (Path(lab.HTTP_FILE).suffix,), "HTTP 下载文件"),
        "download.ftp": ("downloads", Path(lab.FTP_FILE).stem, (Path(lab.FTP_FILE).suffix,), "FTP 下载文件"),
        "server.http": ("www", Path(lab.HTTP_FILE).stem, (Path(lab.HTTP_FILE).suffix,), "WWW 服务文件"),
        "server.ftp": ("ftp", Path(lab.FTP_FILE).stem, (Path(lab.FTP_FILE).suffix,), "FTP 服务文件"),
    }
    files = {"project": project}
    missing = []
    for role, (folder, stem, suffixes, label) in specs.items():
        names = [stem + suffix for suffix in suffixes]
        is_figure = folder == "figure"
        directory = figures if is_figure else bundle / folder
        candidates = [directory / name for name in names]
        selected = candidates
        scope = figures if is_figure else bundle_root
        if is_figure and not any(path.is_file() for path in selected):
            scope = bundle_root / "figure"
            selected = [bundle / folder / name for name in names]
        elif captures is not None and folder == "captures":
            matching = captures.get(stem)
            selected = [matching] if matching is not None else []
        present = [path for path in selected if path.is_file() and path.stat().st_size]
        if len(present) != 1:
            duplicates = ", ".join(path.name for path in present)
            destination = candidates[0] if is_figure else candidates[0].relative_to(bundle).as_posix()
            missing.append(f"{label} 有多个候选文件（{duplicates}）" if duplicates
                           else f"{label}，保存为 {destination}")
        elif not present[0].resolve().is_relative_to(scope):
            missing.append(f"{label} 的文件需位于当前批次内")
        else:
            files[role] = present[0]
    log = bundle / "records" / "telnet-console.txt"
    if log.is_file() and log.resolve().is_relative_to(bundle_root):
        files["console.telnet"] = log
    return files, missing
