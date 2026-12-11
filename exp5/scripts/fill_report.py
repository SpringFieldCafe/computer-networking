"""用已核验的实验五素材填写本地 Word 工作稿的副本。"""

import csv
from io import BytesIO
from pathlib import Path
import re

import transport_lab as lab
from report_evidence import ignored_output

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.image.exceptions import InvalidImageStreamError, UnexpectedEndOfFileError, UnrecognizedImageError
from docx.image.image import Image
from docx.oxml import OxmlElement
from docx.shared import Mm
from docx.text.paragraph import Paragraph


TABLE_FIELDS = ("序号", "源IP", "源端口", "目的IP", "目的端口", "SYN", "ACK", "seq", "ack")
FIGURE_CAPTIONS = {
    "topology": "实验五 eNSP 拓扑",
    "telnet": "R1 登录 R2 及远端命令回显",
    "dns-www": "WWW 域名解析",
    "dns-ftp": "FTP 域名解析",
    "http": "HTTP 获取网页",
    "ftp": "FTP 下载文件",
}


def one_paragraph(document, prefix):
    matches = [p for p in document.paragraphs if p.text.strip().startswith(prefix)]
    if len(matches) != 1:
        raise ValueError(f"工作稿需要一个与 {prefix} 对应的填写位置。")
    return matches[0]


def write_run(paragraph, value):
    if not paragraph.runs:
        paragraph.add_run(value)
        return
    paragraph.runs[0].text = value
    for run in paragraph.runs[1:]:
        run.text = ""


def insert_figure(paragraph, path, caption):
    try:
        image = Image.from_file(str(path))
    except (InvalidImageStreamError, UnexpectedEndOfFileError, UnrecognizedImageError) as exc:
        raise ValueError(f"无法读取截图 {path.name}，请重新保存后归档。") from exc
    width = min(Mm(132), Mm(108) * image.px_width / image.px_height, image.width)
    picture_element = OxmlElement("w:p")
    paragraph._p.addnext(picture_element)
    picture = Paragraph(picture_element, paragraph._parent)
    picture.alignment = WD_ALIGN_PARAGRAPH.CENTER
    picture.add_run().add_picture(str(path), width=int(width))

    caption_element = OxmlElement("w:p")
    picture_element.addnext(caption_element)
    note = Paragraph(caption_element, paragraph._parent)
    note.alignment = WD_ALIGN_PARAGRAPH.CENTER
    note.add_run(caption)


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


def fill(draft, package, summary):
    if summary.get("status") != "ready_for_report" or summary.get("missing"):
        raise ValueError("报告素材仍有待补项，详见该批次的报告素材清单。")
    document = Document(draft)
    rows = packet_rows(package)
    tables = [table for table in document.tables if len(table.columns) == 9
              and table.cell(0, 0).text == "包序号" and table.cell(0, 6).text == "ACK"]
    if len(tables) != 1 or len(tables[0].rows) != 11:
        raise ValueError("工作稿中的 Telnet 实测表须为九列和十行记录。")
    for row, measurement in zip(tables[0].rows[1:], rows):
        for cell, key in zip(row.cells, TABLE_FIELDS):
            write_run(cell.paragraphs[0], measurement[key])

    analysis = summary["analysis"]
    apps = analysis["applications"]
    material = summary["files"]
    http_file, http = keep_one_pair(apps, "http_pairs")
    ftp_file, ftp = keep_one_pair(apps, "ftp_pairs")
    www_file, www = keep_one_pair(apps, "dns_pairs", lab.DOMAIN)
    alias_file, alias = keep_one_pair(apps, "dns_pairs", lab.FTP_DOMAIN)
    ftp_download = analysis["downloads"]["ftp"]
    if not ftp_download["sha256_match"]:
        raise ValueError("截图与报文准备完成后，还需核对 FTP Binary 下载文件。")
    passages = (
        ("拓扑图", "实验工程由 R1–R2 直连和 LSW1 应用网组成，共 8 台设备、6 条链路。", "topology"),
        ("Telnet 登录与远端命令回显",
         f"表 1 选取 TCP 流 {analysis['telnet']['tcp_stream']}，握手对应原帧 "
         f"{rows[0]['原始帧号']}、{rows[1]['原始帧号']}、{rows[2]['原始帧号']}。"
         f"第二、三次握手的确认号分别为 {rows[1]['ack']} 和 {rows[2]['ack']}。"
         "ACK 位为 0 时，表中用破折号表示确认号不参与确认。", "telnet"),
        (f"DNS 解析 {lab.DOMAIN}",
         f"DNS 将 WWW 域名解析为 {www['address']}，查询源地址为 {www['client']}。"
         f"{www_file} 的查询帧为 {www['query_frame']}，应答帧为 {www['response_frame']}。", "dns-www"),
        (f"DNS 解析 {lab.FTP_DOMAIN}",
         f"DNS 将 FTP 域名解析为 {alias['address']}，查询源地址为 {alias['client']}。"
         f"{alias_file} 的查询帧为 {alias['query_frame']}，应答帧为 {alias['response_frame']}。", "dns-ftp"),
        ("HTTP 响应状态与网页获取结果",
         f"HttpClient 通过域名请求 {lab.HTTP_FILE}，服务返回 HTTP 200。"
         f"{http_file} 的请求帧为 {http['request_frame']}，应答帧为 {http['response_frame']}。", "http"),
        ("FTP 文件下载结果",
         f"FtpClient 从 {lab.APP_IP['FTP']}:21 下载 {lab.FTP_FILE}，保存文件 {ftp_download['bytes']} 字节。"
         f"{ftp_file} 的 RETR 帧为 {ftp['request_frame']}，226 响应帧为 {ftp['response_frame']}。"
         "客户端文件与服务器文件的 SHA-256 相同。", "ftp"),
    )
    for index, (prefix, value, role) in enumerate(passages, 1):
        paragraph = one_paragraph(document, prefix)
        write_run(paragraph, value)
        insert_figure(paragraph, package / material[f"figure.{role}"]["path"],
                      f"图 {index}  {FIGURE_CAPTIONS[role]}")
    first_data = next(row for row in rows[3:] if int(row["TCP负载字节数"] or 0) > 0)
    conclusion = one_paragraph(document, "TCP 握手同步通信双方的初始序号")
    write_run(conclusion, f"三次握手完成后，原帧 {first_data['原始帧号']} 的 Seq 为 "
              f"{first_data['seq']}，承载 {first_data['TCP负载字节数']} 字节。"
              f"WWW 和 FTP 域名分别解析为 {www['address']} 和 {alias['address']}。"
              "HTTP 返回 200，FTP 在控制连接上返回 226，保存文件与服务器文件的哈希一致。")
    return document


def save_completed(draft, package, summary):
    document = fill(draft, package, summary)
    name = re.fullmatch(r"学生姓名[：:]\s*(.+?)\s*", one_paragraph(document, "学生姓名").text)
    student_id = next((m for paragraph in document.paragraphs[:25]
                       if (m := re.fullmatch(r"学\s*号[：:]\s*(\d{8,})\s*", paragraph.text))), None)
    if not name or not student_id or re.search(r'[<>:"/\\|?*]', name[1]):
        raise ValueError("请核对工作稿封面上的姓名和学号。")

    ignored_output(lab.LOCAL)
    output = Path(lab.LOCAL) / f"实验5-{student_id[1]}-{name[1]}.docx"
    content = BytesIO()
    document.save(content)
    try:
        with output.open("xb") as stream:
            stream.write(content.getbuffer())
    except FileExistsError:
        raise ValueError("本地已有同名报告。本轮新素材已保留，请先核对现有报告。") from None
    return output
