"""用本轮抓包起点恢复已经运行的三个捕获。"""

import json
import re

from capture_workflow import CaptureError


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
