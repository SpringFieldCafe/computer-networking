"""Read verified protocol rows for the experiment 5 report."""

import csv


TABLE_FIELDS = ("序号", "源IP", "源端口", "目的IP", "目的端口", "SYN", "ACK", "seq", "ack")


def packet_rows(package):
    with (package / "telnet-tcp.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    for row in rows:
        if row.get("ACK") == "0":
            row["ack"] = "—"
    if len(rows) != 10 or any(not row.get(key) for row in rows for key in TABLE_FIELDS):
        raise ValueError("报告需用同一 Telnet 流的十行完整分析表。")
    return rows


def keep_one_pair(applications, field, domain=None):
    for item in applications:
        for pair in item[field]:
            if domain is None or pair.get("domain") == domain:
                return item["capture"], pair
    raise ValueError(f"报告缺少 {domain or field} 的协议证据。")
