"""用本轮抓包起点恢复已经运行的三个捕获。"""

from datetime import datetime
import json
import os
from pathlib import Path
import re

from capture_workflow import CaptureError, sha256


CHECKPOINT_LABEL = "实验五开始"


def checkpoint_paths(bundle):
    return sorted((bundle / "records" / "capture").glob("checkpoint-*.json"))


def read_checkpoint(bundle, links):
    """读取原始起点，拒绝使用未就绪或无法区分的检查点。"""
    ready = []
    for path in checkpoint_paths(bundle):
        try:
            snapshot = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CaptureError(f"本轮抓包起点文件无法读取，{path.name}。") from exc
        if not isinstance(snapshot, dict):
            raise CaptureError(f"本轮抓包起点格式不符，{path.name}。")
        if snapshot.get("status") != "ready" or snapshot.get("label") != CHECKPOINT_LABEL:
            continue
        token = snapshot.get("token")
        if (not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token)
                or path.stem != f"checkpoint-{token}" or snapshot.get("checkpoint") != token
                or not isinstance(snapshot.get("captures"), dict) or set(snapshot["captures"]) != set(links)):
            raise CaptureError(f"本轮抓包起点与三条实验链路不符，{path.name}。")
        ready.append(snapshot)
    if len(ready) > 1:
        raise CaptureError("本轮存在多个原始抓包起点，当前无法唯一接续。")
    return ready[0] if ready else None


def started_by(candidate, capture):
    """PID 在保存起点时已经存在，防止把之后复用的 PID 当成原进程。"""
    try:
        saved_at = datetime.fromisoformat(capture["snapshotted_at"])
        helper_at = datetime.fromisoformat(candidate["capture_helper_started_at"])
        dumpcap_at = datetime.fromisoformat(candidate["started_at"])
        return helper_at <= dumpcap_at <= saved_at
    except (KeyError, TypeError, ValueError):
        return False


def check_prefix(path, capture, link):
    offset = capture.get("offset")
    if not isinstance(offset, int) or offset <= 0:
        raise CaptureError(f"{link} 的抓包起点偏移无效。")
    with path.open("rb") as stream:
        stat = os.fstat(stream.fileno())
        if [stat.st_dev, stat.st_ino] != capture.get("file_identity") or stat.st_size < offset:
            raise CaptureError(f"{link} 的原抓包文件已替换、轮换或截断。")
        data = stream.read(offset)
    if len(data) != offset or sha256(data) != capture.get("prefix_sha256"):
        raise CaptureError(f"{link} 的抓包起点字节与原记录不同。")


def bind_existing(session, checkpoint):
    """复核活动捕获的归属、出生时间及文件前缀，沿用原始偏移。"""
    discovery = session.discover()
    if discovery.get("discovery_error"):
        raise CaptureError(f"无法读取正在运行的抓包进程，{discovery['discovery_error']}")
    sources = {}
    for link in session.required_links:
        saved = checkpoint["captures"][link]
        if not isinstance(saved, dict) or not isinstance(saved.get("path"), str) or not saved["path"]:
            raise CaptureError(f"{link} 的原抓包文件路径无效。")
        path = Path(saved["path"]).resolve()
        matches = [candidate for candidate in discovery["candidates"]
                   if candidate.get("controller_pid") == session.controller_pid
                   and candidate.get("capture_helper_pid") and candidate.get("pid") is not None
                   and candidate.get("pid") == saved.get("capture_pid")
                   and candidate.get("interface") == saved.get("capture_interface")
                   and Path(candidate["path"]).resolve() == path and started_by(candidate, saved)]
        if len(matches) != 1:
            raise CaptureError(f"{link} 的原抓包进程未能唯一匹配，请核对原 Wireshark 窗口是否仍在运行。")
        check_prefix(path, saved, link)
        sources[link] = {**matches[0], "path": str(path), "link": link,
                         "identity_basis": "原抓包起点的进程、文件身份和前缀均已核对"}
    if len({item["pid"] for item in sources.values()}) != len(sources):
        raise CaptureError("原抓包进程与实验链路的关联不唯一。")
    session.mapping = sources.copy()
    session.sources = sources
    session.checkpoints[checkpoint["token"]] = checkpoint
    session.last_checkpoint = checkpoint["token"]
    return sources
