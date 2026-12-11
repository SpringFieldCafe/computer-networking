"""从实验五抓包离线导出 TCP 分析表及 DNS、HTTP、FTP 证据字段。"""

import argparse
import csv
from collections import defaultdict, deque
from datetime import datetime
import json
from pathlib import Path
import shutil
import subprocess

from transport_lab import APP_IP, DOMAIN, FTP_DOMAIN, FTP_FILE, HTTP_FILE, LOCAL, ROUTER_IP
from analyze_capture import AnalysisError, ascii_temporary_directory, integer, parse_export, resolve_tshark

BASIC = ("frame.number", "frame.time_relative", "ip.src", "ip.dst")
TCP = ("tcp.stream", "tcp.srcport", "tcp.dstport")
TELNET_FIELDS = BASIC + TCP + ("tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.reset",
                               "tcp.seq", "tcp.ack", "tcp.len")
APP_FIELDS = BASIC + TCP + ("udp.srcport", "udp.dstport", "dns.id", "dns.flags.response", "dns.qry.name",
                            "dns.answer", "http.host", "http.request.method", "http.request.uri", "http.response.code",
                            "ftp.request.command", "ftp.response.code")


def app_field_names(binary):
    output = subprocess.run([str(binary), "-G", "fields"], capture_output=True, timeout=30, check=True).stdout
    fields = {parts[2] for line in output.decode("utf-8", errors="replace").splitlines()
              if len(parts := line.split("\t")) >= 3 and parts[0] == "F"}
    selected = {field: field for field in (*APP_FIELDS, "ftp.request.arg")}
    selected["dns.answer"] = next((field for field in ("dns.a", "dns.resp.addr") if field in fields), None)
    if missing := [field for field, name in selected.items() if name not in fields]:
        raise AnalysisError("当前 TShark 缺少字段 " + ", ".join(missing))
    return selected


def export_rows(binary, capture, selected, absolute=False):
    with ascii_temporary_directory() as scratch:
        # 旧版 TShark 对中文路径支持有限，原始文件不修改。
        source = Path(scratch) / ("capture" + capture.suffix.lower())
        shutil.copyfile(capture, source)
        command = [str(binary), "-n", "-r", str(source), "-o",
                   "tcp.relative_sequence_numbers:" + ("FALSE" if absolute else "TRUE"),
                   "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
                   "-E", "occurrence=a", "-E", "aggregator=|"]
        for field in selected.values():
            command.extend(("-e", field))
        result = subprocess.run(command, capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise AnalysisError(f"{capture.name} 解析失败。{result.stderr.decode('utf-8', errors='replace').strip()}")
    return sorted(parse_export(result.stdout, selected)[0], key=lambda row: int(row["frame.number"]))


def direction(row, client, server, port):
    if (row["ip.src"], row["ip.dst"], row["tcp.dstport"]) == (client, server, port):
        return "request"
    if (row["ip.src"], row["ip.dst"], row["tcp.srcport"]) == (server, client, port):
        return "response"
    return ""


def flags(row):
    return tuple(integer(row[f"tcp.flags.{name}"]) for name in ("syn", "ack", "fin", "reset"))


def next_syn_sequence(row):
    sequence, size = integer(row["tcp.seq"]), integer(row["tcp.len"])
    return (sequence + size + 1) % (2 ** 32) if sequence is not None and size is not None else None


def find_handshake(rows):
    syn = next((i for i, (side, row) in enumerate(rows) if side == "request" and flags(row) == (1, 0, 0, 0)), None)
    if syn is None or (client_next := next_syn_sequence(rows[syn][1])) is None:
        return None
    syn_ack = next((i for i in range(syn + 1, len(rows)) if rows[i][0] == "response"
                    and flags(rows[i][1]) == (1, 1, 0, 0) and integer(rows[i][1]["tcp.ack"]) == client_next), None)
    if syn_ack is None or (server_next := next_syn_sequence(rows[syn_ack][1])) is None:
        return None
    last_ack = next((i for i in range(syn_ack + 1, len(rows)) if rows[i][0] == "request"
                     and flags(rows[i][1]) == (0, 1, 0, 0) and integer(rows[i][1]["tcp.seq"]) == client_next
                     and integer(rows[i][1]["tcp.ack"]) == server_next), None)
    return (syn, syn_ack, last_ack) if last_ack is not None else None


def telnet_table(packets, selected_stream=None):
    streams = defaultdict(list)
    for row in packets:
        side = direction(row, ROUTER_IP["R1"], ROUTER_IP["R2"], "23")
        stream = integer(row["tcp.stream"])
        if side and stream is not None:
            streams[stream].append((side, row))
    handshakes = {stream: triple for stream, rows in streams.items() if (triple := find_handshake(rows)) is not None}
    if selected_stream is None:
        if len(handshakes) > 1:
            raise AnalysisError("有多个已握手的 Telnet 连接，请用 --stream 选择 " + ", ".join(map(str, handshakes)))
        selected_stream = next(iter(handshakes), None)
    if selected_stream not in handshakes:
        raise AnalysisError("选定连接缺少完整三次握手。请在 R1 发起 Telnet 前开启 R1–R2 链路抓包。")

    rows = streams[selected_stream]
    handshake = handshakes[selected_stream]
    examples = [(caption, rows[index][1]) for caption, index in zip(("SYN", "SYN-ACK", "ACK"), handshake)]
    for _, row in rows[handshake[-1] + 1:]:
        syn, _, fin, rst = flags(row)
        if fin or rst:
            break
        if not syn:
            examples.append(("数据阶段", row))
        if len(examples) == 10:
            break
    return selected_stream, [{"序号": n, "阶段": phase, "原始帧号": row["frame.number"], "源IP": row["ip.src"],
                              "源端口": row["tcp.srcport"], "目的IP": row["ip.dst"], "目的端口": row["tcp.dstport"],
                              "SYN": row["tcp.flags.syn"], "ACK": row["tcp.flags.ack"], "seq": row["tcp.seq"],
                              "ack": row["tcp.ack"], "TCP负载字节数": row["tcp.len"]}
                             for n, (phase, row) in enumerate(examples, 1)]


def telnet_evidence(packets, selected_stream=None):
    stream, rows = telnet_table(packets, selected_stream)
    data = rows[3:]
    missing = [] if len(data) == 7 else ["Telnet 握手后的 7 个包"]
    if not any((integer(row["TCP负载字节数"]) or 0) > 0 for row in data):
        missing.append("Telnet 的 TCP 数据负载")
    return {"tcp_stream": stream, "data_stage_rows": len(data),
            "complete": not missing, "missing": missing}, rows


def application_evidence(packets):
    observations = []
    clients = {APP_IP["Client"], APP_IP["PC1"]}
    domains = {DOMAIN: APP_IP["WWW"], FTP_DOMAIN: APP_IP["FTP"]}
    pending_dns = {}
    http_requests = defaultdict(deque)
    ftp_downloads = {}
    dns_pairs, http_pairs, ftp_pairs = [], [], []

    for row in packets:
        src, dst, frame = row["ip.src"], row["ip.dst"], row["frame.number"]
        label = ""
        name = row["dns.qry.name"].lower().rstrip(".")
        transaction = row["dns.id"]
        if name in domains and transaction:
            response = integer(row["dns.flags.response"])
            if (response == 0 and src in clients and dst == APP_IP["DNS"]
                    and row["udp.dstport"] == "53" and row["udp.srcport"]):
                pending_dns[(name, transaction, src, row["udp.srcport"])] = frame
                label = "DNS 查询"
            if response == 1 and src == APP_IP["DNS"] and dst in clients and row["udp.srcport"] == "53":
                label = "DNS 响应"
                query = pending_dns.pop((name, transaction, dst, row["udp.dstport"]), None)
                if query is not None and domains[name] in row["dns.answer"].split("|"):
                    dns_pairs.append({"domain": name, "address": domains[name], "client": dst,
                                      "query_frame": query, "response_frame": frame})

        stream = integer(row["tcp.stream"])
        http_side = direction(row, APP_IP["Client"], APP_IP["WWW"], "80")
        if http_side == "request" and stream is not None and row["http.request.method"]:
            expected_get = (row["http.host"].lower() in (DOMAIN, DOMAIN + ":80")
                            and row["http.request.method"] == "GET"
                            and row["http.request.uri"] in (f"/{HTTP_FILE}", f"http://{DOMAIN}/{HTTP_FILE}"))
            http_requests[stream].append(frame if expected_get else None)
            if expected_get:
                label = "HTTP GET"
        if http_side == "response" and row["http.response.code"]:
            label = "HTTP 响应"
            for code in row["http.response.code"].split("|"):
                if (integer(code) or 0) >= 200 and http_requests[stream]:
                    request = http_requests[stream].popleft()
                    if request is not None and code == "200":
                        http_pairs.append({"stream": stream, "request_frame": request, "response_frame": frame})

        ftp_side = direction(row, APP_IP["Client"], APP_IP["FTP"], "21")
        if ftp_side == "request" and stream is not None:
            arguments = row["ftp.request.arg"].split("|")
            for index, command in enumerate(row["ftp.request.command"].upper().split("|")):
                if command in ("RETR", "LIST", "NLST", "MLSD", "STOR", "APPE", "ABOR"):
                    ftp_downloads.pop(stream, None)
                if command == "RETR" and index < len(arguments):
                    if arguments[index].strip() in (FTP_FILE, f"/{FTP_FILE}"):
                        ftp_downloads[stream] = frame
                        label = "FTP RETR"
        if ftp_side == "response" and row["ftp.response.code"]:
            label = "FTP 响应"
            for code in row["ftp.response.code"].split("|"):
                if code == "226" or (integer(code) or 0) >= 400:
                    request = ftp_downloads.pop(stream, None)
                    if request is not None and code == "226":
                        ftp_pairs.append({"stream": stream, "file": FTP_FILE, "request_frame": request,
                                          "response_frame": frame})

        if label:
            # FTP 参数可能含登录信息。仅保留命令类型、响应码和验证过的文件名。
            observation = {"事件": label, **{field: row[field] for field in APP_FIELDS}}
            observation["ftp.request.command"] = "RETR" if label == "FTP RETR" else ""
            observations.append(observation)

    return {"dns_answers": sorted({pair["domain"] for pair in dns_pairs}), "dns_pairs": dns_pairs,
            "http_get_200": bool(http_pairs), "http_pairs": http_pairs,
            "ftp_retr_226": bool(ftp_pairs), "ftp_pairs": ftp_pairs}, observations


def missing_application_evidence(summaries):
    answers = {name for summary in summaries for name in summary["dns_answers"]}
    missing = [f"DNS {name} 的请求与正确应答" for name in (DOMAIN, FTP_DOMAIN) if name not in answers]
    if not any(summary["http_get_200"] for summary in summaries):
        missing.append(f"HTTP {HTTP_FILE} 的 GET/200")
    if not any(summary["ftp_retr_226"] for summary in summaries):
        missing.append(f"FTP {FTP_FILE} 的 RETR/226")
    return missing


def write_csv(path, rows, fields):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("telnet", "apps"))
    parser.add_argument("captures", nargs="+", type=Path, help="已保存的 PCAP 或 PCAPNG")
    parser.add_argument("--stream", type=int, help="Telnet 捕获包含多条连接时指定 tcp.stream")
    parser.add_argument("--absolute", action="store_true", help="TCP 表使用原始序号，默认使用相对序号")
    parser.add_argument("--tshark", help="已有的 tshark.exe 路径")
    parser.add_argument("--require-complete", action="store_true", help="保存分析结果后，证据缺项时返回非零状态")
    args = parser.parse_args()
    if args.mode == "telnet" and len(args.captures) != 1:
        parser.error("Telnet 分析接受一份 R1–R2 链路抓包")
    if args.mode == "apps" and (args.stream is not None or args.absolute):
        parser.error("--stream 和 --absolute 用于 Telnet 分析")

    try:
        binary = resolve_tshark(args.tshark)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        output = LOCAL / "analysis" / f"{args.mode}-{stamp}"
        if args.mode == "telnet":
            packets = export_rows(binary, args.captures[0], {field: field for field in TELNET_FIELDS}, args.absolute)
            summary, rows = telnet_evidence(packets, args.stream)
            summary.update(input=args.captures[0].name,
                           sequence_numbers="absolute" if args.absolute else "relative")
            missing = summary["missing"]
            output.mkdir(parents=True)
            write_csv(output / "telnet-tcp.csv", rows, list(rows[0]))
            print(f"TCP 三次握手齐全，已提取 {len(rows) - 3}/7 个数据阶段包。")
        else:
            selected = app_field_names(binary)
            summaries, events = [], []
            for path in args.captures:
                status, rows = application_evidence(export_rows(binary, path, selected))
                summaries.append({"capture": path.name, **status})
                events.extend({"抓包": path.name, **row} for row in rows)
            summary = summaries
            missing = missing_application_evidence(summaries)
            output.mkdir(parents=True)
            write_csv(output / "applications.csv", events, ("抓包", "事件", *APP_FIELDS))
        (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except (AnalysisError, ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"抓包分析停止：{exc}\n")
    print(f"分析目录 {output}")
    if args.require_complete and missing:
        parser.exit(1, "提交证据待补：" + "；".join(missing) + "\n")


if __name__ == "__main__":
    main()
