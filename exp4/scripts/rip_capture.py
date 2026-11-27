"""离线提取五处抓包的 RIPv2 更新、路由条目和端到端 ICMP 转发证据。"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from rip_lab import EXPECTED_HOPS, HOSTS, LINKS, LOCAL
from analyze_capture import AnalysisError, ascii_temporary_directory, integer, parse_export, resolve_tshark

FIELDS = (
    "frame.number", "frame.time_relative", "eth.src", "eth.dst", "ip.src", "ip.dst", "ip.id", "ip.ttl",
    "udp.srcport", "udp.dstport", "rip.command", "rip.version", "rip.family", "rip.ip", "rip.netmask",
    "rip.next_hop", "rip.metric", "rip.route_tag", "icmp.type", "icmp.ident", "icmp.seq",
)
RIP_ENTRY_FIELDS = ("rip.family", "rip.ip", "rip.netmask", "rip.next_hop", "rip.metric", "rip.route_tag")
REQUEST_WINDOWS = {"normal": (1, 4, 5), "link-down": (1, 2, 3, 5)}
PC_IPS = tuple(HOSTS[name][0] for name in ("PC1", "PC2"))


def export_fields(binary, capture):
    # 配套旧版 TShark 不支持包含中文的抓包路径，分析副本使用纯英文临时路径。
    with ascii_temporary_directory() as scratch:
        source = Path(scratch) / ("capture" + capture.suffix.lower())
        shutil.copyfile(capture, source)
        command = [str(binary), "-n", "-r", str(source), "-T", "fields", "-E", "header=y",
                   "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=|"]
        for field in FIELDS:
            command.extend(("-e", field))
        result = subprocess.run(command, capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise AnalysisError(f"{capture.name} 解析失败：{result.stderr.decode('utf-8', errors='replace').strip()}")
    return parse_export(result.stdout, {field: field for field in FIELDS})[0]


def path_matches(packets, order):
    matches = []
    for (ip_id, identifier, sequence), by_window in packets.items():
        if set(by_window) != set(order) or any(len(by_window[window]) != 1 for window in order):
            continue
        frames = [by_window[window][0] for window in order]
        ttls = [frame["ttl"] for frame in frames]
        if all(ttl is not None for ttl in ttls) and all(a - b == 1 for a, b in zip(ttls, ttls[1:])):
            matches.append({"ip_id": ip_id, "icmp_identifier": identifier, "icmp_sequence": sequence,
                            "observations": frames})
    return matches


def analyze(capture_dir, phase, binary):
    sources = {}
    for path in capture_dir.iterdir():
        matched = re.fullmatch(r"window([1-5])\.(pcap|pcapng|cap)", path.name, re.I)
        if matched and path.is_file():
            window = int(matched[1])
            if window in sources:
                raise AnalysisError(f"window {window} 有多份抓包，请保留本阶段的一份文件。")
            sources[window] = path
    if not sources:
        raise AnalysisError("未找到以 window1.pcap、window2.pcap 等名称保存的抓包。")

    required = set(range(1, len(LINKS) + 1))
    if phase == "link-down":
        required.remove(4)
    parsed = {"phase": phase, "input_files": {n: path.name for n, path in sorted(sources.items())},
              "missing_windows": sorted(required - set(sources)), "rip_packets": {}, "response_intervals": []}
    previous_response = {}
    echo_requests = defaultdict(lambda: defaultdict(list))
    echo_replies = defaultdict(lambda: defaultdict(list))
    selected_rows = {}

    for window, capture in sorted(sources.items()):
        rows = export_fields(binary, capture)
        rip_packets, selected = [], []
        for row in rows:
            src, dst = row["ip.src"], row["ip.dst"]
            frame, timestamp = int(row["frame.number"]), float(row["frame.time_relative"])
            if integer(row["rip.version"]) == 2 and "520" in (row["udp.srcport"], row["udp.dstport"]):
                selected.append(row)
                command = integer(row["rip.command"])
                entry_fields = [row[field].split("|") if row[field] else [] for field in RIP_ENTRY_FIELDS]
                aligned = len({len(field) for field in entry_fields}) == 1
                entries = [dict(zip(RIP_ENTRY_FIELDS, values)) for values in zip(*entry_fields)] if aligned else []
                rip_packets.append({"frame": frame, "time_seconds": timestamp, "src": src, "dst": dst,
                                    "command": command, "route_entries": entries,
                                    "route_fields_aligned": aligned})
                if command == 2 and dst == "224.0.0.9":
                    key = (window, src)
                    if key in previous_response:
                        prev_frame, prev_time = previous_response[key]
                        parsed["response_intervals"].append({"window": window, "src": src, "first_frame": prev_frame,
                                                             "second_frame": frame, "seconds": round(timestamp - prev_time, 6)})
                    previous_response[key] = (frame, timestamp)
            icmp_type = integer(row["icmp.type"])
            request = icmp_type == 8 and (src, dst) == PC_IPS
            reply = icmp_type == 0 and (dst, src) == PC_IPS
            if request or reply:
                selected.append(row)
                echo = echo_requests if request else echo_replies
                key = tuple(row[field] for field in ("ip.id", "icmp.ident", "icmp.seq"))
                if all(key):
                    echo[key][window].append({"window": window, "frame": frame, "ttl": integer(row["ip.ttl"])})
        parsed["rip_packets"][window] = rip_packets
        selected_rows[window] = selected

    order = REQUEST_WINDOWS[phase]
    parsed["matched_echo_requests"] = path_matches(echo_requests, order)
    parsed["matched_echo_replies"] = path_matches(echo_replies, order[::-1])
    return parsed, selected_rows


def save_analysis(output, summary, windows):
    output.mkdir(parents=True)
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for window, rows in windows.items():
        with (output / f"window{window}.csv").open("x", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_dir", type=Path, help="存放同一阶段 window1.pcap 等抓包文件的目录")
    parser.add_argument("--phase", required=True, choices=EXPECTED_HOPS)
    parser.add_argument("--tshark", help="已有的 tshark.exe 路径")
    args = parser.parse_args()
    try:
        binary = resolve_tshark(args.tshark)
        summary, windows = analyze(args.capture_dir, args.phase, binary)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        output = LOCAL / "analysis" / f"{args.phase}-{stamp}"
        save_analysis(output, summary, windows)
    except (AnalysisError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"抓包分析停止：{exc}\n")
    print(f"分析目录 {output}")
    print(f"同一窗口同一发送方的组播 Response 间隔数 {len(summary['response_intervals'])}")
    print(f"TTL 逐跳匹配的 Echo Request/Reply 数 {len(summary['matched_echo_requests'])}/{len(summary['matched_echo_replies'])}")
    if summary["missing_windows"]:
        print("待补抓包窗口 " + ", ".join(map(str, summary["missing_windows"])))


if __name__ == "__main__":
    sys.exit(main())
