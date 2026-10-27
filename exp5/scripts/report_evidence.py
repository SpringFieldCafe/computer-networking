"""按同一实验批次归档报告材料并核验协议证据。"""

from datetime import datetime
import json
from pathlib import Path
import shutil
import subprocess

import transport_capture as capture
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
ANALYSIS_ERRORS = (capture.AnalysisError, OSError, ValueError, subprocess.SubprocessError)


def ignored_output(path):
    """实验原始材料与分析结果均保存在 Git 忽略的本地位置。"""
    if not path.resolve().is_relative_to(lab.LOCAL.resolve()):
        raise ValueError("输出目录必须在实验五的 local 内。")
    check = subprocess.run(["git", "check-ignore", "--quiet", "--", str(path / ".privacy-check")],
                           cwd=lab.ROOT.parent, capture_output=True, timeout=10, check=False)
    if check.returncode:
        raise ValueError("输出目录尚未由 Git 忽略，请核对当前实验批次。")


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


def archive_files(project, files, output):
    manifest = {}
    for role, path in files.items():
        relative = Path("figure", path.name) if role.startswith("figure.") else path.relative_to(project.parent)
        target = output / "files" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = sha256(path.read_bytes())
        shutil.copy2(path, target)
        if sha256(target.read_bytes()) != digest:
            raise OSError(f"归档期间文件发生变化，请关闭抓包窗口后重新归档 {relative.as_posix()}。")
        stat = target.stat()
        manifest[role] = {
            "path": target.relative_to(output).as_posix(), "sha256": digest, "bytes": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(timespec="seconds"),
        }
    return manifest


def analyze_captures(output, manifest, tshark, selected_stream):
    issues = []
    reports = {"telnet": {}, "applications": [], "downloads": {}}
    captures = {role.removeprefix("capture."): output / item["path"]
                for role, item in manifest.items() if role.startswith("capture.")}
    rows, events = [], []
    binary = None
    if captures:
        try:
            binary = capture.resolve_tshark(tshark)
        except ANALYSIS_ERRORS as exc:
            issues.append(f"TShark 无法用于本轮分析，{exc}")

    if binary and "telnet" in captures:
        try:
            fields = {field: field for field in capture.TELNET_FIELDS}
            reports["telnet"], rows = capture.telnet_evidence(
                capture.export_rows(binary, captures["telnet"], fields), selected_stream)
            reports["telnet"]["capture"] = captures["telnet"].name
            issues.extend(reports["telnet"]["missing"])
            capture.write_csv(output / "telnet-tcp.csv", rows, list(rows[0]))
        except ANALYSIS_ERRORS as exc:
            issues.append(str(exc))

    app_inputs = [captures[key] for key in ("dns", "client") if key in captures]
    if binary and app_inputs:
        try:
            fields = capture.app_field_names(binary)
        except ANALYSIS_ERRORS as exc:
            issues.append(f"应用层字段无法读取，{exc}")
        else:
            for path in app_inputs:
                try:
                    status, observed = capture.application_evidence(capture.export_rows(binary, path, fields))
                except ANALYSIS_ERRORS as exc:
                    issues.append(f"{path.name} 分析失败，{exc}")
                    continue
                reports["applications"].append({"capture": path.name, **status})
                events.extend({"抓包": path.name, **item} for item in observed)
            capture.write_csv(output / "applications.csv", events, ("抓包", "事件", *capture.APP_FIELDS))
    issues.extend(capture.missing_application_evidence(reports["applications"]))

    for kind in ("http", "ftp"):
        actual = manifest.get(f"download.{kind}")
        server = manifest.get(f"server.{kind}")
        if actual and server:
            same = actual["sha256"] == server["sha256"]
            reports["downloads"][kind] = {"sha256_match": same, "bytes": actual["bytes"], "sha256": actual["sha256"]}
            if kind == "ftp" and not same:
                issues.append("FTP Binary 下载文件的 SHA-256 与服务器文件不一致")
    return reports, issues


def collect(project, tshark=None, selected_stream=None, *, captures=None):
    files, missing = collect_files(project, captures=captures)
    if not any(role.startswith(("capture.", "figure.", "download.")) for role in files):
        raise ValueError("当前批次的抓包、现场截图和下载文件仍待采集。")

    moment = datetime.now().astimezone()
    output = project.parent / "records" / moment.strftime("报告素材-%Y%m%d-%H%M%S-%f")
    ignored_output(output)
    output.mkdir(parents=True, exist_ok=False)
    try:
        manifest = archive_files(project, files, output)
        analysis, issues = analyze_captures(output, manifest, tshark, selected_stream)
    except (OSError, ValueError) as exc:
        (output / "归档错误.txt").write_text(str(exc) + "\n", encoding="utf-8")
        raise RuntimeError(f"素材归档中止，保留已复制文件及诊断于 {output}。") from exc

    missing.extend(issues)
    summary = {"collected_at": moment.isoformat(timespec="seconds"), "batch": project.parent.name,
               "status": "evidence_pending" if missing else "ready_for_report",
               "files": manifest, "analysis": analysis, "missing": missing}
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    note = ["# 实验五报告素材", "", f"批次 `{summary['batch']}`，归档于 {summary['collected_at']}。",
            "", "## 待补项", ""]
    note += [f"- {item}" for item in missing] if missing else ["协议与文件核验通过，现场截图供复核。"]
    note += ["", "## 文件", ""] + [f"- `{item['path']}`" for item in manifest.values()]
    note += ["", "协议记录见本目录的 CSV 和 summary.json。"]
    (output / "报告素材.md").write_text("\n".join(note) + "\n", encoding="utf-8")
    return output, summary
