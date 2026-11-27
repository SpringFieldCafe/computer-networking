"""按正常和断链两个阶段运行实验四，保留可复核的本地实测证据。"""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

import rip_lab
import rip_capture
from capture_workflow import CaptureError, CaptureSession, now, write_json
from collect_switches import console_owners
from launch_assistant import needs_elevation, process_elevated, start_elevated
from pc_console import PCConsole


WINDOWS = {
    f"window{number}": (left, right)
    for number, (left, right) in enumerate(rip_lab.LINKS, 1)
}
ROUTE_POLL_SECONDS = 4
RIP_OBSERVATION_SECONDS = 65
HANDOFF_EXIT_CODE = 10  # 通知批处理关闭已移交的原窗口。
RUN_ERRORS = (RuntimeError, OSError, ValueError, subprocess.SubprocessError, EOFError, ET.ParseError)


def load_project(selected=None):
    if selected is None:
        candidates = sorted((rip_lab.LOCAL / "topology").glob("*/实验4-RIPv2.topo"))
        if not candidates:
            raise ValueError("请先用 rip_lab.py prepare 生成实验四批次。")
        selected = candidates[-1]
    project = Path(selected).resolve()
    if not project.is_relative_to(rip_lab.LOCAL.resolve()):
        raise ValueError("请选择 exp4/local 内的完整实验四拓扑。")
    topo = rip_lab.read_topology(project)
    ports = rip_lab.validate_topology(topo)
    devices = {device.get("name"): device for device in topo.findall("./devices/dev")}
    hosts = {}
    for name, (address, gateway) in rip_lab.HOSTS.items():
        settings = dict(re.findall(r"-(simpc_\w+)\s+(\S+)", devices[name].get("settings", "")))
        mac = settings.get("simpc_mac", "")
        if not re.fullmatch(r"(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}", mac, re.I):
            raise ValueError(f"{name} 缺少原生 PC MAC，请核对选定工程。")
        hosts[name] = {"ip": address, "gateway": gateway, "mask": rip_lab.MASK, "mac": mac}
    links = {
        label: {
            "endpoints": [
                {
                    "device_id": devices[name].get("id"),
                    "port_index": int(rip_lab.ROUTER_INDEX[port]) if name in ports else 0,
                    "interface_name": port,
                }
                for name, port, _ in ends
            ]
        }
        for label, ends in WINDOWS.items()
    }
    return project, ports, hosts, links


def capture_mapping(path):
    if path is None:
        return {}
    mapping = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(mapping, dict) or not mapping.keys() <= WINDOWS.keys():
        raise ValueError("抓包映射须为以 window1 至 window5 为键的 JSON 对象。")
    if any(not isinstance(value, str) for value in mapping.values()):
        raise ValueError("抓包映射的每项须为该链路活动抓包文件的路径。")
    return mapping


def confirm(message):
    if input(message + "\n准备好后按 Enter，输入文字可停止。\n").strip():
        raise RuntimeError("用户停止本轮。")


class RipAssistant:
    def __init__(self, project, ports, hosts, links, tshark, mapping, folder, *, console_pid):
        self.project, self.ports, self.hosts, self.links = project, ports, hosts, links
        self.tshark, self.mapping, self.folder = tshark, mapping, folder
        self.pc = None
        self.active_phase = None
        self.record = {
            "data_kind": "eNSP 实测",
            "project": str(project),
            "project_sha256": hashlib.sha256(project.read_bytes()).hexdigest(),
            "console_ports": ports,
            "console_pid": console_pid,
            "started_at": now(),
            "status": "running",
            "phases": {},
            "issues": [],
        }
        (folder / "figure").mkdir(parents=True, exist_ok=False)
        self.save()

    def relative(self, path):
        return Path(path).relative_to(self.folder).as_posix()

    def save(self):
        pending = self.folder / "run.json.tmp"
        write_json(pending, self.record)
        pending.replace(self.folder / "run.json")

    def prepare(self):
        self.pc = PCConsole(
            self.record["console_pid"], self.hosts, local_root=rip_lab.LOCAL, expected_mask=rip_lab.MASK,
            capture_screenshots=False,
        )
        probe = self.pc.probe(output_dir=self.folder / "pc-identity")
        write_json(self.folder / "pc-probe.json", probe)
        self.save()
        if probe["status"] != "ready":
            raise RuntimeError("PC 身份或参数待核对，请查看 pc-probe.json 并确认两台 PC 的命令页。")

    def begin_phase(self, phase, mapping):
        names = tuple(WINDOWS) if phase == "normal" else tuple(name for name in WINDOWS if name != "window4")
        session = CaptureSession(
            names, self.hosts, self.folder / "captures", mapping=mapping,
            link_metadata=self.links, require_active=True,
        )
        print("请只按助手提示开启缺少的链路抓包，开启后保持 Wireshark 捕获运行。", flush=True)
        for name in names:
            left, right = WINDOWS[name]
            print(f"  {name}  {left[0]} {left[1]} — {right[0]} {right[1]}", flush=True)
        discovery = session.enroll_missing(timeout=None, progress=lambda message: print(message, flush=True))
        write_json(self.folder / f"{phase}-capture-map.json", discovery)
        if discovery["status"] != "ready":
            raise CaptureError(f"{phase} 的抓包尚未就绪，请查看对应 capture-map.json。")
        session.mapping = {capture["link"]: capture for capture in discovery["captures"]}
        start = session.checkpoint(f"{phase}-start")
        if start["status"] != "ready":
            raise CaptureError(f"{phase} 无法建立抓包起点，请保留窗口并查看检查点记录。")
        self.record["phases"][phase] = {"started_at": now()}
        self.active_phase = phase, session, start
        self.save()
        return session

    def wait_routes(self, phase):
        print(f"等待 {phase} 的三台路由器达到课件预期下一跳，核对通过后自动继续。", flush=True)
        attempt = 1
        while True:
            folder = self.folder / "records" / phase / f"sample-{attempt:02d}"
            if rip_lab.collect(self.project, phase, output=folder) == 0:
                self.record["phases"][phase]["routing_tables"] = self.relative(folder)
                self.save()
                return
            attempt += 1
            time.sleep(ROUTE_POLL_SECONDS)

    def check_console_owner(self):
        owners = console_owners(list(self.ports.values()))
        if owners[0]["PID"] != self.record["console_pid"]:
            raise RuntimeError("当前 Console 进程已变化，请核对原工程和设备。")

    def ping(self, phase, session):
        self.check_console_owner()
        if session.checkpoint(f"{phase}-before-ping")["status"] != "ready":
            raise CaptureError(f"{phase} 抓包检查点未就绪。")
        target = self.hosts["PC2"]["ip"]
        print(f"{phase} 由 PC1 发起一组 ping {target}，保留实际应答。", flush=True)
        ping = self.pc.ping("PC1", target, output_dir=self.folder / "ping" / phase)
        self.record["phases"][phase]["ping"] = {
            "status": ping["status"],
            "sent": ping["sent"],
            "received": ping["received"],
            "raw_file": self.relative(ping["raw_file"]),
        }
        self.save()
        if ping["status"] != "completed" or ping["unknown"]:
            raise RuntimeError(f"{phase} 的 ping 输出待核对，已保存原文。")
        if not ping["received"]:
            raise RuntimeError(f"{phase} 的 ping 未收到应答，已保存现场记录。")

    def archive_phase(self):
        phase, session, start = self.active_phase
        self.active_phase = None
        snapshot = session.export_phase(phase, start)
        entry = self.record["phases"][phase]
        entry["captures"] = self.relative(snapshot["output_dir"])
        entry["capture_status"] = snapshot["status"]
        self.save()
        return snapshot

    def analyze_phase(self, phase):
        snapshot = self.archive_phase()
        if snapshot["status"] != "complete":
            raise CaptureError(f"{phase} 的分段抓包有待核项，详情见 capture-summary.json。")
        summary, rows = rip_capture.analyze(Path(snapshot["output_dir"]), phase, self.tshark)
        folder = self.folder / "analysis" / phase
        rip_capture.save_analysis(folder, summary, rows)
        entry = self.record["phases"][phase]
        entry.update(
            analysis=self.relative(folder),
            matched_requests=len(summary["matched_echo_requests"]),
            matched_replies=len(summary["matched_echo_replies"]),
        )
        gaps = self.record["issues"]
        if summary["missing_windows"] or not entry["matched_requests"] or not entry["matched_replies"]:
            gaps.append(f"{phase} 待核对相应窗口的 ICMP 逐跳证据。")
        if phase == "normal":
            intervals = summary["response_intervals"]
            for window, router_end in ((2, WINDOWS["window2"][1]), (3, WINDOWS["window3"][0])):
                if not any(sample["window"] == window and sample["src"] == router_end[2] for sample in intervals):
                    gaps.append(f"window{window} 缺少同一 R2 接口的相邻组播 Response 间隔。")
        self.save()

    def write_notes(self):
        status = {"completed": "两阶段电子证据已保存", "evidence_pending": "已保存，部分证据待核对",
                  "stopped": "本轮已停止，请核对已保存记录"}[self.record["status"]]
        notes = [
            "# 实验四实测记录", "", status, "",
            "| 阶段 | ping 发出 | ping 收到 | 路由表 | 分段抓包 | 离线分析 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for name, title in (("normal", "正常"), ("link-down", "断链")):
            entry = self.record["phases"].get(name, {})
            ping = entry.get("ping", {})
            values = [
                title, ping.get("sent"), ping.get("received"),
                entry.get("routing_tables"), entry.get("captures"), entry.get("analysis"),
            ]
            notes.append("| " + " | ".join(str(value) if value is not None else "待补" for value in values) + " |")
        if self.record["issues"]:
            notes.extend(("", "## 待核对", "", *(f"- {issue}" for issue in self.record["issues"])))
        notes.extend(("", "现场截图由用户放入 `figure/`。RIP 慢收敛拓展另行实测。", ""))
        (self.folder / "实测记录.md").write_text("\n".join(notes), encoding="utf-8")

    def run(self):
        try:
            self.prepare()
            normal = self.begin_phase("normal", self.mapping)
            confirm("正常阶段的五处抓包已绑定。确认工程处于完整连线，且五台设备已启动。")
            self.check_console_owner()
            if hashlib.sha256(self.project.read_bytes()).hexdigest() != self.record["project_sha256"]:
                raise RuntimeError("拓扑文件在预检后变化，请从原工程重新启动助手。")
            config_log = self.folder / "records" / "configure"
            if rip_lab.collect(self.project, "normal", apply=True, output=config_log):
                raise RuntimeError("路由器配置回读待核对，请查看 records/configure。")
            observe_until = time.monotonic() + RIP_OBSERVATION_SECONDS
            self.record["configuration_log"] = self.relative(config_log)
            self.save()
            self.wait_routes("normal")
            self.ping("normal", normal)
            remaining = observe_until - time.monotonic()
            if remaining > 0:
                print(f"继续保留正常阶段抓包约 {remaining:.0f} 秒，以记录周期性 RIPv2 通告。", flush=True)
                time.sleep(remaining)
            self.analyze_phase("normal")

            down = self.begin_phase("link-down", {
                link: source for link, source in normal.mapping.items() if link != "window4"
            })
            print(f"正常阶段已归档。请截取正常阶段所需画面，截图放入 {self.folder / 'figure'}。", flush=True)
            confirm("保持 window1、2、3、5 抓包运行。在 eNSP 断开 window4（R1–R3 直连）后回到助手。")
            self.record["link_down_confirmed_at"] = now()
            self.save()
            self.wait_routes("link-down")
            self.ping("link-down", down)
            self.analyze_phase("link-down")
            self.record["status"] = "evidence_pending" if self.record["issues"] else "completed"
        except (*RUN_ERRORS, KeyboardInterrupt) as exc:
            self.record["status"] = "stopped"
            self.record["issues"].append("用户中断本轮。" if isinstance(exc, KeyboardInterrupt) else str(exc))
            if self.active_phase:
                try:
                    self.archive_phase()
                except RUN_ERRORS as archive_error:
                    self.record["issues"].append(f"保存当前抓包窗口时遇到问题：{archive_error}")
            raise
        finally:
            self.record["finished_at"] = now()
            self.save()
            self.write_notes()
            print(f"本轮记录目录\n{self.folder}", flush=True)
        return int(self.record["status"] != "completed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", choices=("check", "run"), default="run")
    parser.add_argument("--project", type=Path, help="指定 exp4/local 下的完整拓扑，默认最近批次")
    parser.add_argument("--tshark", help="指定本机已有的 tshark.exe")
    parser.add_argument("--capture-map", type=Path, help="可选的窗口与活动抓包路径映射 JSON")
    parser.add_argument("--from-cmd", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--confirmed-console-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        project, ports, hosts, links = load_project(args.project)
        tshark = rip_capture.resolve_tshark(args.tshark)
        if args.action == "check":
            print(f"拓扑静态检查通过\n{project}\nConsole {ports}\nTShark {tshark}")
            return 0
        if sys.platform != "win32":
            raise ValueError("实测入口需要本机 Windows eNSP。")
        capture_map = args.capture_map.resolve() if args.capture_map is not None else None
        mapping = capture_mapping(capture_map)
        runs = (rip_lab.LOCAL / "runs").resolve()
        if not runs.is_relative_to(rip_lab.LOCAL.resolve()):
            raise ValueError("运行记录须保存在 exp4/local 内。")
        privacy = subprocess.run(
            ["git", "check-ignore", "--quiet", "--", str(runs / ".privacy-check")],
            cwd=rip_lab.ROOT.parent, capture_output=True, timeout=10, check=False,
        )
        if privacy.returncode:
            raise ValueError("实验四运行目录须由 Git 忽略。")

        confirmed_pid = args.confirmed_console_pid
        if confirmed_pid is None:
            print(f"请在 eNSP 打开并启动本批次工程\n{project}", flush=True)
            confirm("打开 PC1、PC2 的“命令行”页，保持两台 PC 停在 PC> 提示符。")
        pid = console_owners(list(ports.values()))[0]["PID"]
        if confirmed_pid is not None and pid != confirmed_pid:
            raise RuntimeError("确认权限期间 eNSP 进程已变化，请重新启动助手并核对工程。")
        if needs_elevation(process_elevated(), [process_elevated(pid)]):
            if confirmed_pid is not None:
                raise RuntimeError("Windows 启动后权限仍低于 eNSP，请核对管理员授权。")
            command = [
                "-X", "utf8", "-B", str(Path(__file__).resolve()), "run",
                "--project", str(project), "--tshark", str(tshark),
                "--confirmed-console-pid", str(pid),
            ]
            if capture_map is not None:
                command.extend(("--capture-map", str(capture_map)))
            print("eNSP 正以管理员身份运行。请在 Windows 权限提示中确认，随后在新窗口继续。", flush=True)
            if not start_elevated(command, cwd=Path.cwd()):
                raise RuntimeError("Windows 未启动管理员助手，请重新双击并确认权限提示。")
            return HANDOFF_EXIT_CODE if args.from_cmd else 0

        runs.mkdir(parents=True, exist_ok=True)
        import msvcrt
        with (runs / ".assistant.lock").open("a+b") as lock:
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RuntimeError("已有实验四助手在运行，请回到该窗口。") from exc
            folder = runs / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            return RipAssistant(
                project, ports, hosts, links, tshark, mapping, folder, console_pid=pid,
            ).run()
    except RUN_ERRORS as exc:
        print(f"实验四助手停止：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        if args.confirmed_console_pid is not None and sys.stdin.isatty():
            try:
                input("按 Enter 关闭助手。")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    sys.exit(main())
