"""按课件顺序自动运行实验3的一个工程；用户预先打开设备、PC页与抓包。"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import socket
import shutil
import sys
import time
import traceback

import collect_switches as collector
from lab_spec import EXPERIMENTS, TOPOLOGY_FILES
from prepare_topology import read_topology, validate_topology
from continuation import inspect_configuration, verified_history
from part1_evidence import check_port_vlan
from part2_evidence import check_routed_test
from capture_identity import bridge_mac

ROOT = Path(__file__).resolve().parents[1]
STATUS_LABELS = {'completed': '自动采集与核对完成（现场补拍清单另核对）', 'evidence_pending': '实测已记录，仍有待补证据',
                 'needs_attention': '已停止，需按提示处理', 'ready_check_only': '准备条件核对通过',
                 'continuation_ready': '当前状态与接续计划已核对',
                 'preparing': '准备中', 'running': '运行中', 'interrupted': '已中断'}


class EvidenceError(RuntimeError):
    def __init__(self, result):
        super().__init__('抓包窗口或必要路径证据不完整；已停止，保留同一次测试的原包及 capture-export-failure.json')
        self.result = result


def now():
    return datetime.now(timezone(timedelta(hours=8))).isoformat(timespec='microseconds')


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def load_project(part, bundle=None):
    if part not in EXPERIMENTS:
        raise ValueError('请选择实验3的 part1 或 part2')
    folder = Path(bundle).resolve() if bundle else collector.latest_bundle()
    if not folder.is_relative_to((ROOT/'local').resolve()):
        raise ValueError('工程必须位于 exp3/local')
    manifest = json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
    path = folder/TOPOLOGY_FILES[part]
    if not manifest.get('files_sha256', {}).get(path.name):
        raise ValueError('批次清单缺少工程来源哈希，请核对工程目录')
    topo = read_topology(path)
    validate_topology(topo, part, manifest)
    hosts, devices = {}, {d.get('name'): d for d in topo.findall('./devices/dev')}
    for name, host in EXPERIMENTS[part]['hosts'].items():
        settings = dict(re.findall(r'-(simpc_\w+)\s+(\S+)', devices[name].get('settings', '')))
        hosts[name] = {**host, 'mac': settings['simpc_mac'], 'device_id': devices[name].get('id')}
    metadata = {}
    for a, ap, b, bp in EXPERIMENTS[part]['links']:
        metadata[f'{a}-{b}'] = {'endpoints': [
            {'device_name': name, 'device_id': devices[name].get('id'), 'port_index': port-1, 'port': port,
             'interface_name': f'Ethernet0/0/{port}'} for name, port in ((a, ap), (b, bp))]}
    return folder, hosts, metadata


def plan(part):
    if part == 'part1':
        return [('part1-default', [('PC1', 'PC2', True), ('PC1', 'PC3', True), ('PC1', 'PC4', True)]),
                ('part1-vlan2', [('PC1', 'PC2', True), ('PC1', 'PC3', False), ('PC1', 'PC4', False)])]
    if part == 'part2':
        return [('part2-access', [('PC1', 'PC2', False)]),
                ('part2-routing', [('PC1', 'PC3', True), ('PC3', 'PC1', True),
                                   ('PC1', 'PC2', True), ('PC2', 'PC1', True), ('PC1', 'PC4', True)])]
    raise ValueError('未知工程')


def required_sources(part):
    return sorted(EXPERIMENTS[part]['hosts'])


def capture_items(exported):
    evidence = exported.get('capture_evidence', {})
    return list(evidence.values()) if isinstance(evidence, dict) else evidence


def forwarding_evidence(exported, source_ip, target_ip, cross_vlan):
    """跨观察点匹配同一完整ICMP请求，保留原帧引用而不补造字段。"""
    groups = {}
    for item in capture_items(exported):
        for row in item.get('analysis', {}).get('frames', []):
            if (row.get('source_ip'), row.get('destination_ip'), row.get('icmp_type')) != (source_ip, target_ip, 8):
                continue
            if not row.get('icmp_complete'):
                continue
            key = (row.get('icmp_id'), row.get('icmp_seq'), row.get('icmp_payload_hex'))
            groups.setdefault(key, []).append({'link': item.get('link'), 'source_frame': row.get('source_frame'),
                'ttl': row.get('ip_ttl'), 'source_mac': row.get('source_mac'), 'destination_mac': row.get('destination_mac'),
                'vlans': [tag['vlan'] for tag in row.get('vlan_tags', [])]})
    result = []
    for (ident, seq, _), copies in groups.items():
        good = False
        if cross_vlan:
            for before in copies:
                for after in copies:
                    if (before['vlans'] and after['vlans'] and before['vlans'] != after['vlans'] and
                        isinstance(before['ttl'], int) and isinstance(after['ttl'], int) and
                        before['ttl'] == after['ttl']+1 and
                        (before['source_mac'], before['destination_mac']) != (after['source_mac'], after['destination_mac'])):
                        good = True
        else:
            good = (len({x['link'] for x in copies}) > 1 and len({x['ttl'] for x in copies}) == 1 and
                    None not in {x['ttl'] for x in copies} and
                    all(x['source_mac'] and x['destination_mac'] for x in copies) and
                    len({(x['source_mac'], x['destination_mac']) for x in copies}) == 1)
        result.append({'icmp_id': ident, 'icmp_seq': seq, 'copies': copies,
                       'cross_vlan': cross_vlan, 'forwarding_observed': good})
    return result


def state_issues(part, name, responses, routed=False):
    """只检查真实回读；未识别的接口/STP状态保留为待就绪。"""
    responses = {key: collector.normalize_console(value) for key, value in responses.items()}
    ports = sorted({ap if a == name else bp for a, ap, b, bp in EXPERIMENTS[part]['links'] if name in (a, b)})
    physical = {}
    for line in responses['display interface brief'].splitlines():
        m = re.match(r'^\s*(?:Ethernet|Eth)0/0/(\d+)\s+(\S+)\s+(\S+)', line, re.I)
        if m:
            physical[int(m[1])] = (m[2].lower(), m[3].lower())
    issues = [f'{name} Ethernet0/0/{p} 尚未 up/up' for p in ports if physical.get(p) != ('up', 'up')]
    stp = responses['display stp brief']
    disabled = bool(re.search(r'(?:STP.*(?:disabled|not.*enabled)|not.*enabled.*STP)', stp, re.I))
    if not disabled:
        forwarding = {int(m[1]) for line in stp.splitlines()
                      if (m := re.search(r'(?:Ethernet|Eth)0/0/(\d+)\b.*\bFORWARDING\b', line, re.I))}
        issues += [f'{name} Ethernet0/0/{p} STP 转发状态待就绪' for p in ports if p not in forwarding]
    if routed and name == 'S1':
        brief = responses['display ip interface brief']
        for vlan in (100, 200):
            row = next((line for line in brief.splitlines() if re.match(fr'^\s*Vlanif\s*{vlan}\s', line, re.I)), '')
            if len(re.findall(r'\bup\b', row, re.I)) < 2:
                issues.append(f'S1 Vlanif{vlan} 尚未 up/up')
    return issues


def query_console(port, commands, output):
    """只有 runner 固定查询和 ARP 清表命令可进入这里；目标始终为本机工程端口。"""
    transcript, responses = [], {}
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            sock.settimeout(0.3)
            sock.sendall(b'\r\n')
            banner = collector.read_prompt(sock)
            transcript.append(banner)
            if banner.rstrip().endswith(']'):
                sock.sendall(b'return\r\n')
                transcript.append(collector.read_prompt(sock))
            for command in commands:
                transcript.append('COMMAND: '+command+'\n')
                sock.sendall(command.encode('ascii')+b'\r\n')
                try:
                    answer = collector.read_prompt(sock)
                except collector.ConsoleError as exc:
                    transcript.append(exc.partial)
                    raise
                transcript.append(answer)
                responses[command] = answer
                if collector.ERROR.search(answer):
                    raise RuntimeError('设备命令失败：'+command)
    finally:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text('\n\n'.join(transcript), encoding='utf-8')
    return responses


def validate_protocol_evidence(summaries):
    """第二部分要求的协议类别按帧内容核对，配置推导不参与替代。"""
    echo = [g for s in summaries for g in s.get('icmp_echo_groups', []) if g.get('matched_pairs', 0)]
    arp = [g for s in summaries for g in s.get('arp_groups', []) if g.get('matched_pairs', 0)]
    missing = []
    for relation, label in [('same_vlan', '同VLAN ICMP请求/应答'), ('cross_vlan', '跨VLAN ICMP请求/应答')]:
        if not any(g.get('vlan_relation') == relation for g in echo):
            missing.append(label)
    for source, target, label in [
        ('192.168.100.1', '192.168.100.3', '同网段PC1查询PC3的ARP请求/应答'),
        ('192.168.100.1', '192.168.100.254', '跨网段PC1查询网关的ARP请求/应答'),
        ('192.168.200.254', '192.168.200.2', '跨网段S1查询PC2的ARP请求/应答')]:
        if not any(g.get('requester_ip') == source and g.get('target_ip') == target for g in arp):
            missing.append(label)
    return missing


class ProjectRunner:
    def __init__(self, part, bundle=None, *, mapping=None, pc_factory=None, capture_factory=None,
                 collect_fn=None, guard_fn=None, query_fn=None, analyze_fn=None, progress=print,
                 sleep=time.sleep, kind='eNSP实测', interactive=False, inspect_fn=None, repeat_current=False):
        self.part = part
        self.bundle, self.hosts, self.link_metadata = load_project(part, bundle)
        self.ports = list(EXPERIMENTS[part]['switches'].values())
        cached_mapping = ROOT/'local'/'state'/f'{part}-capture-map.json'
        self.mapping = (json.loads(cached_mapping.read_text(encoding='utf-8'))
                        if mapping is None and cached_mapping.exists() else mapping)
        self.pc_factory, self.capture_factory = pc_factory, capture_factory
        self.collect_fn = collect_fn or collector.collect
        self.guard_fn = guard_fn or collector.runtime_guard
        self.query_fn = query_fn or query_console
        self.inspect_fn = inspect_fn or inspect_configuration
        self.repeat_current = repeat_current
        self.analyze_fn = analyze_fn
        self.progress, self.sleep = progress, sleep
        self.interactive = interactive
        self.prepare_attempt = 0
        self.folder = ROOT/'local'/'runs'/(datetime.now(timezone(timedelta(hours=8))).strftime('%Y%m%dT%H%M%S.%f%z')+'-'+part)
        self.folder.mkdir(parents=True, exist_ok=False)
        self.record = {'kind': kind, 'part': part, 'bundle': str(self.bundle), 'started_at': now(),
                       'status': 'preparing', 'pings': [], 'stages': [], 'events': [], 'missing': [],
                       'manual_actions': [], 'observations': [],
                       'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        self.pc, self.captures = None, None
        if part == 'part1':
            self.record['manual_checklist'] = [
                '补拍本轮完整拓扑，显示PC1/2接Ethernet1/2、PC3/4接Ethernet13/14。',
                '按需补拍四台PC参数页及六组ping输出；原文和自动截图路径见本轮记录。',
                '按需补拍配置前后VLAN/端口表及Wireshark对应帧详情；原包及帧号见广播范围核对表。']
        else:
            self.record['manual_checklist'] = [
                '补拍第二部分完整拓扑及四台PC参数，显示两条trunk、VLAN100/200与网关地址。',
                '按需补拍初始失败测试与路由后五组ping的目标及发送/接收统计；原文和自动截图路径见本轮记录。',
                '补拍S2/S3 access与trunk、S1 trunk与Vlanif配置及三台交换机发包后的MAC表；配置/ARP/路由原文已自动保存。',
                '从本轮已保存的同VLAN与跨VLAN原包补拍ICMP、ARP详情及trunk标签，帧号见path_evidence与转发对照表；无需为补图重发ping。']
        self.flush()

    def event(self, detail):
        self.progress(detail)
        self.record['events'].append({'at': now(), 'detail': detail})
        self.flush()

    def flush(self):
        save_json(self.folder/'run.json', self.record)
        self.write_notes()

    def write_notes(self):
        lines = ['# 实验3本轮记录', '', '数据类别：'+self.record['kind'],
                 '工程：'+self.part+'；状态：'+STATUS_LABELS.get(self.record['status'], self.record['status']), '',
                 '| 阶段 | 源PC | 目标PC | 理论预期 | 实测发送/接收 | 核对结果 |',
                 '| --- | --- | --- | --- | --- | --- |']
        for row in self.record['pings']:
            actual = row['actual']
            lines.append(f'| {row["stage"]} | {row["source"]} | {row["target"]} | '
                         f'{"通" if row["expected"] else "不通"} | {actual.get("sent", "待核")}/{actual.get("received", "待核")} | '
                         f'{"符合预期" if row["matches_expected"] else "待排查"} |')
        lines += ['', '## PC参数实际回读', '', '| PC | IPv4 | 掩码 | 网关 | MAC |', '| --- | --- | --- | --- | --- |']
        for source, identity in self.record.get('pc_probe', {}).get('hosts', {}).items():
            lines.append('| '+' | '.join('未设置' if v == '' else str(v) if v is not None else '待回读' for v in [source, identity.get('observed_ip'),
                         identity.get('observed_mask'), identity.get('observed_gateway'), identity.get('observed_mac')])+' |')
        lines += ['', '## 交换机配置与发包后表项', '']
        for stage in self.record['stages']:
            lines.append('- '+stage['stage']+'：配置回读 '+stage['configuration']+'；发包后回读 '+stage.get('after_ping', '待采集'))
            if stage.get('after_ping'):
                for device in EXPERIMENTS[self.part]['switches']:
                    path = Path(stage['after_ping'])/(device+'.txt')
                    if not path.exists():
                        continue
                    original = path.read_text(encoding='utf-8')
                    for command in ('display mac-address', 'display arp', 'display ip routing-table'):
                        match = re.search(r'(?ms)^COMMAND: '+re.escape(command)+r'\n(.*?)(?=^COMMAND: |\Z)', original)
                        if match:
                            lines += ['', f'### {stage["stage"]} / {device} / {command}（实测原文）',
                                      '', '```text', match[1].strip(), '```', '']
        lines += ['', '## 抓包分析实际统计', '',
                  '| 阶段/链路 | 帧数 | VLAN标签 | Echo请求/应答 | ARP请求/应答 |',
                  '| --- | --- | --- | --- | --- |']
        for stage in self.record['stages']:
            for item in stage.get('analysis', []):
                summary = item['summary']
                counts = summary.get('protocol_counts', {})
                lines.append(f'| {stage["stage"]}/{item.get("link")} | {summary.get("total_frames", "待核")} | '
                             f'{",".join(summary.get("observed_vlan_ids", {})) or "无标签"} | '
                             f'{counts.get("icmp_echo_requests", 0)}/{counts.get("icmp_echo_replies", 0)} | '
                             f'{counts.get("arp_requests", 0)}/{counts.get("arp_replies", 0)} |')
        lines += ['', '## 三层转发与二层转发的逐帧对照', '']
        for row in self.record['pings']:
            observed = next((x for x in row.get('forwarding_evidence', []) if x.get('forwarding_observed')), None)
            if not observed:
                continue
            lines += [f'### {row["source"]}到{row["target"]}，ICMP标识符{observed["icmp_id"]}、序号{observed["icmp_seq"]}', '',
                      '| 观察链路 | 原帧号 | VLAN标签 | TTL | 源MAC | 目的MAC |', '| --- | --- | --- | --- | --- | --- |']
            for copy in observed['copies']:
                lines.append('| '+' | '.join(str(v) for v in [copy['link'], copy['source_frame'],
                             ','.join(map(str, copy['vlans'])) or '无标签', copy['ttl'],
                             copy['source_mac'], copy['destination_mac']])+' |')
            lines += ['']
        lines += ['', '原始命令输出、清表记录、设备回读、截图与抓包路径详见 run.json。']
        for row in self.record['pings']:
            evidence = row.get('broadcast_evidence')
            if not evidence:
                continue
            lines += ['', f'### {row["stage"]} PC1到{row["target"]}：广播范围与端点应答', '',
                      '| 链路 | 理论应收到ARP广播 | 实际ARP请求原帧号 | ARP配对数 | ICMP配对数 |',
                      '| --- | --- | --- | --- | --- |']
            for item in evidence['links']:
                lines.append(f'| {item["link"]} | {"是" if item["expected_arp_broadcast"] else "否"} | '
                             f'{",".join(map(str, item["arp_request_frames"])) or "0帧"} | '
                             f'{len(item["arp_pairs"])} | {len(item["icmp_pairs"])} |')
            lines += ['', '核对结果：'+evidence['status']+'；原包路径和哈希见 run.json。']
        lines += ['', '## 待补证据或人工操作', '']
        items = self.record['missing']+self.record['manual_actions']
        lines += ['- '+str(item) for item in items] or ['当前没有列出的缺项；最终状态见上方。']
        if self.record.get('manual_checklist'):
            lines += ['', '## 现场补拍清单（人工核对）', '']
            lines += ['- [ ] '+item for item in self.record['manual_checklist']]
        lines += ['', '## 实际观察', ''] + ['- '+str(x) for x in self.record['observations']]
        (self.folder/'实测记录.md').write_text('\n'.join(lines)+'\n', encoding='utf-8')

    def prepare(self):
        self.prepare_attempt += 1
        stage = plan(self.part)[0][0]
        self.event('正在核对工程和 Console 归属')
        guard = self.guard_fn(stage, self.ports, self.bundle)
        self.record['runtime_guard'] = guard
        archive = self.folder/'project-source'
        archive.mkdir(exist_ok=True)
        for name in (TOPOLOGY_FILES[self.part], 'manifest.json'):
            target = archive/name
            if not target.exists():
                shutil.copyfile(self.bundle/name, target)
        self.record['project_source'] = str(archive)
        owner = guard.get('console_owners', [{}])[0].get('PID')
        if not owner:
            raise RuntimeError('未核对到 eNSP Console 所属进程')
        if self.pc_factory is None:
            from pc_console import PCConsole
            self.pc_factory = PCConsole
        self.pc = self.pc_factory(owner, self.hosts)
        self.event('正在回读PC身份和参数：'+', '.join(required_sources(self.part)))
        probe = self.pc.probe(required_sources(self.part), output_dir=self.folder/'pc-identity'/f'attempt-{self.prepare_attempt}')
        self.record['pc_probe'] = probe
        if probe.get('status') != 'ready':
            if probe.get('error'):
                raise RuntimeError('PC预检失败：'+probe['error'])
            raise RuntimeError('请打开必要PC的“命令行”页并保持打开：'+', '.join(required_sources(self.part)))
        if any(not all(probe.get('hosts', {}).get(name, {}).get(key)
                for key in ('verified_ip', 'verified_mac', 'verified_mask', 'verified_gateway')) for name in self.hosts):
            raise RuntimeError('四台PC的IP/MAC/掩码/网关尚未全部核对成功，尚未配置或ping')
        self.connect_captures()
        self.event('PC与抓包预检完成，开始核对接续位置')

    def connect_captures(self):
        if self.capture_factory is None:
            from capture_workflow import CaptureSession
            self.capture_factory = CaptureSession
        # 桥MAC来自本轮Console实际回读；不能用拓扑PC MAC或根桥ID替代。
        bridges = {}
        for name, port in EXPERIMENTS[self.part]['switches'].items():
            output = self.folder/'capture-identity'/f'attempt-{self.prepare_attempt}-{name}.txt'
            responses = self.query_fn(port, ['display stp'], output)
            bridges[name] = bridge_mac(collector.normalize_console(responses['display stp']))
        for info in self.link_metadata.values():
            for endpoint in info['endpoints']:
                endpoint['bridge_mac'] = bridges.get(endpoint['device_name'])
        self.record['capture_bridge_identity'] = bridges
        owner = self.record['runtime_guard'].get('console_owners', [{}])[0].get('PID')
        self.captures = self.capture_factory(list(self.link_metadata), self.hosts, self.folder/'captures',
                                             mapping=self.mapping, link_metadata=self.link_metadata,
                                             require_active=True, automatic_identity=True, controller_pid=owner,
                                             kind='测试夹具' if self.record['kind'] == '测试夹具' else '实测抓包')
        discovery = self.captures.discover()
        if discovery.get('needs_input') and self.interactive:
            self.event('按实际桥MAC、端口及持续写入情况自动接入抓包；缺少或静止的链路再逐条提示开启')
            discovery = self.captures.enroll_missing(progress=self.event)
        self.record['capture_discovery'] = discovery
        if discovery.get('captures'):
            self.mapping = dict(getattr(self.captures, 'mapping', None) or {item['link']: item for item in discovery['captures']})
            save_json(self.folder/'capture-map.json', self.mapping)
            save_json(ROOT/'local'/'state'/f'{self.part}-capture-map.json', self.mapping)
        if discovery.get('status') != 'ready':
            save_json(self.folder/'capture-mapping-needed.json', discovery)
            raise RuntimeError('抓包尚未按链路就绪；请手动开始各链路抓包，映射提示见 capture-mapping-needed.json')

    def save_capture_bindings(self):
        sources = getattr(self.captures, 'sources', None)
        if isinstance(sources, dict) and sources:
            previous = self.mapping or {}
            for link, source in sources.items():
                old = previous.get(link, {})
                if isinstance(old, dict) and old.get('path') and old['path'] != source['path']:
                    self.event('已为 '+link+' 切换至持续写入的抓包，已核验的历史原包保留。')
            self.mapping = dict(getattr(self.captures, 'mapping', None) or {**previous, **sources})
            self.record['capture_discovery']['captures'] = [item for item in self.mapping.values() if isinstance(item, dict)]
            save_json(self.folder/'capture-map.json', self.mapping)
            save_json(ROOT/'local'/'state'/f'{self.part}-capture-map.json', self.mapping)

    def prepare_continuation(self):
        state = self.inspect_fn(self.part, self.query_fn, self.folder/'continuation-state')
        tests = [(stage, a, b, ok) for stage, rows in plan(self.part) for a, b, ok in rows]
        history = verified_history(ROOT, self.part, self.bundle, self.hosts, self.record['kind'],
            self.record['runtime_guard'], self.record['capture_discovery']['captures'], tests, self.folder)
        order = [stage for stage, _ in plan(self.part)]
        index = order.index(state['stage'])
        if any(order.index(row['stage']) > index for row in history['pings']):
            history['rejected'].append({'reason': '设备配置已回到较早阶段，当前阶段重新采集'})
            history.update(source=None, pings=[], stages={})
        if self.repeat_current:
            history['pings'] = [row for row in history['pings'] if order.index(row['stage']) < index]
        self.history = history
        self.record['pings'] = history['pings']
        self.record['continuation'] = {**state, 'source_run': history['source'],
            'repeat_current': self.repeat_current,
            'reused_tests': [[row['stage'], row['source'], row['target']] for row in history['pings']],
            'rejected_history': history['rejected'],
            'pending_tests': [[s, a, b] for s, a, b, _ in tests
                              if order.index(s) >= index and not any(
                                  (row['stage'], row['source'], row['target']) == (s, a, b) for row in history['pings'])]}
        for row in history['pings']:
            if self.part == 'part1':
                self.check_part1_evidence(row)
            else:
                row['path_evidence'] = check_routed_test(row['stage'], row['source'], row['target'], self.hosts, row['capture'])
                if row['path_evidence']['missing']:
                    raise RuntimeError('历史测试的第二部分必要路径证据尚未通过核验，请查看接续记录')
            if not row['actual'].get('screenshot') or not Path(row['actual']['screenshot']).is_file():
                self.record['missing'].append(f'{row["stage"]} {row["source"]}→{row["target"]} 的现场截图（历史原文和原包已复用）')
            if row['stage'] == 'part2-routing':
                row['forwarding_evidence'] = forwarding_evidence(row['capture'], self.hosts[row['source']]['ip'],
                    self.hosts[row['target']]['ip'], self.hosts[row['source']]['vlan'] != self.hosts[row['target']]['vlan'])
                if not any(x['forwarding_observed'] for x in row['forwarding_evidence']):
                    self.record['missing'].append(f'{row["source"]}→{row["target"]} 跨观察点的MAC/TTL/VLAN对照证据')
        self.event(f'当前配置阶段：{state["stage"]}；已核验并复用{len(history["pings"])}组历史测试，'
                   f'接下来采集{len(self.record["continuation"]["pending_tests"])}组测试')
        return state

    def check_part1_evidence(self, row):
        result = check_port_vlan(row['stage'], row['target'], self.hosts, row['capture'])
        row['broadcast_evidence'] = result
        self.record['missing'] += [f'{row["stage"]} PC1→{row["target"]}：{gap}' for gap in result['missing']]
        if result['missing']:
            self.flush()
            raise RuntimeError('第一部分广播范围或端点报文证据待补；保留当前配置阶段，请按缺项检查抓包。'
                               '当前阶段另存补采用 assistant.py run part1 --repeat-current；早期阶段缺项另行补做')

    def audit_collection(self):
        """自动材料与现场补拍分开列项；保留中止轮次的缺项清单。"""
        checks = []
        from capture_workflow import CaptureError, analyze_frames, parse_capture
        probe = self.record.get('pc_probe', {}).get('hosts', {})
        for name in self.hosts:
            identity = probe.get(name, {})
            checks.append({'item': name+' IP/MAC/掩码/网关实际回读',
                'passed': all(identity.get(k) for k in
                    ('verified_ip', 'verified_mac', 'verified_mask', 'verified_gateway'))})
        for stage, tests in plan(self.part):
            saved = next((s for s in self.record['stages'] if s['stage'] == stage), {})
            analyses = saved.get('analysis', [])
            analyzed_links = set()
            for entry in analyses:
                try:
                    directory = Path(entry['result_directory'])
                    metadata = json.loads((directory/'运行记录.json').read_text(encoding='utf-8'))
                    if (metadata.get('status') == 'success' and (directory/'字段.csv').is_file()
                            and (directory/'汇总.json').is_file()):
                        analyzed_links.add(entry['link'])
                except (KeyError, ValueError, OSError):
                    pass
            checks.append({'item': stage+f' {len(self.link_metadata)}路字段CSV与协议分析',
                           'passed': analyzed_links == set(self.link_metadata)})
            for key, label in (('configuration', '配置回读'), ('after_ping', '发包后交换机表项')):
                valid = False
                try:
                    directory = Path(saved[key])
                    manifest = json.loads((directory/'manifest.json').read_text(encoding='utf-8'))
                    valid = (manifest.get('status') == 'configuration_verified'
                             and manifest.get('stage') == stage)
                    for name in EXPERIMENTS[self.part]['switches']:
                        log = directory/(name+'.txt')
                        valid = (valid and log.is_file()
                            and manifest.get('devices', {}).get(name, {}).get('configuration_ok') is True
                            and hashlib.sha256(log.read_bytes()).hexdigest() == manifest.get('files', {}).get(log.name))
                except (KeyError, ValueError, OSError):
                    pass
                checks.append({'item': stage+' '+label, 'passed': valid})
            for source, target, _ in tests:
                rows = [row for row in self.record['pings']
                        if (row['stage'], row['source'], row['target']) == (stage, source, target)]
                valid = len(rows) == 1 and rows[0].get('matches_expected') is True
                if valid:
                    row = rows[0]
                    key = 'broadcast_evidence' if self.part == 'part1' else 'path_evidence'
                    valid = row.get(key, {}).get('status') == 'verified'
                    items = capture_items(row.get('capture', {}))
                    valid = valid and {i.get('link') for i in items} == set(self.link_metadata)
                    reparsed = {}
                    for item in items:
                        try:
                            raw = Path(item['window_path']).read_bytes()
                            valid = valid and hashlib.sha256(raw).hexdigest() == item['window_sha256']
                            reparsed[item['link']] = {**item, 'analysis': analyze_frames(parse_capture(raw).frames, self.hosts, self.record['kind'])}
                            archive = item['source']
                            valid = valid and hashlib.sha256(Path(archive['raw_copy']).read_bytes()).hexdigest() == archive['sha256']
                        except (KeyError, OSError, ValueError, CaptureError):
                            valid = False
                    if valid:
                        proof = (check_port_vlan(stage, target, self.hosts, {'capture_evidence': reparsed}) if self.part == 'part1'
                                 else check_routed_test(stage, source, target, self.hosts, {'capture_evidence': reparsed}))
                        valid = proof['status'] == 'verified'
                label = '广播/端点应答' if self.part == 'part1' else '必要路径、ARP及MAC/TTL/VLAN'
                checks.append({'item': f'{stage} {source}→{target}统计、{len(self.link_metadata)}路原包及{label}核对', 'passed': bool(valid)})
        if self.part == 'part2':
            summaries = [item['summary'] for s in self.record['stages'] if s['stage'] == 'part2-routing'
                         for item in s.get('analysis', [])]
            gaps = validate_protocol_evidence(summaries)
            checks.append({'item': '同/跨VLAN ICMP配对及三类ARP请求/应答分析',
                           'passed': not gaps, 'missing': gaps})
        result = {'kind': self.record['kind'], 'automatic_checks': checks,
                  'automatic_status': 'complete' if all(c['passed'] for c in checks) else 'pending',
                  'manual_status': '待用户按现场补拍清单核对',
                  'manual_checklist': self.record.get('manual_checklist', [])}
        self.record['collection_checklist'] = result
        save_json(self.folder/'collection-checklist.json', result)
        if self.record['status'] in ('completed', 'evidence_pending') and result['automatic_status'] != 'complete':
            self.record['missing'] += [gap for c in checks if not c['passed'] for gap in (c.get('missing') or [c['item']])]
            self.record['missing'] = list(dict.fromkeys(self.record['missing']))
            self.record['status'] = 'evidence_pending'

    # 保留已有本地检查代码的调用入口。
    audit_part1_collection = audit_collection

    def checkpoint(self, label):
        result = self.captures.checkpoint(label)
        self.save_capture_bindings()
        if result.get('status') != 'ready' or not result.get('token'):
            self.record['missing'] += [str(x) for x in result.get('missing', [])]
            raise RuntimeError('抓包检查点未就绪，尚未执行对应ping：'+label)
        return result

    def export(self, label, checkpoint, expectations=None, verifier=None, optional=False):
        attempts = []
        for attempt in range(4):
            try:
                result = self.captures.export_phase(label, checkpoint=checkpoint, expectations=expectations)
            except (RuntimeError, OSError, ValueError) as exc:
                if not optional:
                    raise
                result = {'status': 'incomplete', 'capture_evidence': {}, 'missing': [str(exc)]}
            gaps = [str(x) for x in result.get('missing', [])]
            links = {i.get('link') for i in capture_items(result)}
            if links != set(self.link_metadata):
                gaps.append('链路窗口不齐：'+', '.join(sorted(set(self.link_metadata)-links)))
            if verifier and links == set(self.link_metadata):
                proof = verifier(result)
                result['test_verification'] = proof
                gaps += proof['missing']
                if proof['missing']:
                    result['capture_status_before_test_verification'] = result.get('status')
                    result['status'] = 'incomplete'
                    result['missing'] = [*result.get('missing', []), *proof['missing']]
            if result.get('status') != 'complete' and not gaps:
                gaps.append('抓包导出尚未完成，详见本轮链路状态')
            complete = (result.get('status') == 'complete' and not gaps
                        and {i.get('link') for i in capture_items(result)} == set(self.link_metadata))
            attempts.append({'attempt': attempt+1, 'summary_path': result.get('summary_path'), 'missing': gaps})
            result['export_attempts'] = attempts
            if result.get('summary_path'):
                save_json(Path(result['summary_path']), result)
            if complete:
                return result
            if attempt == 3 or any(re.search(r'轮换|替换|截断|源路径已改变|原始字节已变化', gap) for gap in gaps):
                break
            self.event(f'抓包报文或文件尾尚未齐全，等待后重读同一次测试（{attempt+1}/3），不重发ping：'+label)
            self.sleep(attempt+1)
        if optional:
            save_json(self.folder/('aggregate-export-failure-'+label+'.json'), result)
            return result
        self.record['missing'] += gaps
        save_json(self.folder/'capture-export-failure.json', result)
        raise EvidenceError(result)

    def wait_ready(self, stage, timeout=50):
        deadline = time.monotonic()+timeout
        attempt = 0
        while True:
            attempt += 1
            issues = []
            for name, port in EXPERIMENTS[self.part]['switches'].items():
                commands = ['display interface brief', 'display stp brief', 'display ip interface brief']
                output = self.folder/'readiness'/stage/f'{attempt:02d}-{name}.txt'
                responses = self.query_fn(port, commands, output)
                issues += state_issues(self.part, name, responses, stage == 'part2-routing')
            if not issues:
                self.event('接口与转发状态已就绪：'+stage)
                return
            self.event('等待链路收敛：'+'；'.join(issues))
            if time.monotonic() >= deadline:
                raise RuntimeError('链路或Vlanif状态未就绪；已保存每次回读，尚未发起本阶段ping')
            self.sleep(2)

    def clear_core_arp(self, label):
        self.guard_fn('part2-routing', self.ports, self.bundle)
        commands = ['reset arp dynamic', 'display arp']
        for attempt in range(2):
            output = self.folder/'arp'/label/('S1.txt' if attempt == 0 else 'S1-retry-2.txt')
            response = self.query_fn(EXPERIMENTS[self.part]['switches']['S1'], commands, output)
            limited = re.search(r'(?i)interval\s+for\s+running\s+the\s+reset\s+arp\s+command\s+is\s+at\s+least\s+20\s+seconds',
                                response.get('reset arp dynamic', ''))
            if limited:
                if attempt:
                    raise RuntimeError('S1等待后仍提示ARP清理间隔至少20秒，已保留两次回读；本次ping尚未发送')
                self.event('S1要求两次ARP清理至少间隔20秒，等待21秒后重试；本次ping尚未发送')
                self.sleep(21)
                continue
            remaining = [h['ip'] for h in self.hosts.values() if re.search(r'(?<![\d.])'+re.escape(h['ip'])+r'(?![\d.])', response['display arp'])]
            if remaining:
                raise RuntimeError('S1动态ARP清理后仍有实验主机表项，已保留回读，请核查')
            return

    def ping(self, stage, source, target, expected, index):
        label = f'{index:02d}-{source}-{target}'
        folder = self.folder/'pings'/stage/label
        self.event(f'{stage}：准备 {source} ping {self.hosts[target]["ip"]}，4次（先回读参数并清ARP）')
        clear = self.pc.clear_arp(source, output_dir=folder/'arp')
        if clear.get('status') != 'completed' or not clear.get('verified_clear'):
            raise RuntimeError(f'{source} ARP清理未核对成功；请查看原始命令输出')
        if stage == 'part2-routing' and self.hosts[source]['vlan'] != self.hosts[target]['vlan']:
            self.clear_core_arp(label)
        checkpoint = self.checkpoint(stage+'-'+label)
        self.event(f'{stage}：提交 {source} 到 {target} 的有限次ping')
        actual = self.pc.ping(source, self.hosts[target]['ip'], count=4, output_dir=folder)
        known = actual.get('status') == 'completed' and actual.get('sent') == 4 and not actual.get('unknown')
        received = actual.get('received')
        matches = bool(known and isinstance(received, int) and ((received > 0) if expected else received == 0))
        self.record['pings'].append({'stage': stage, 'source': source, 'target': target,
                                    'expected': expected, 'actual': actual, 'matches_expected': matches,
                                    'capture_bindings': list(self.record['capture_discovery']['captures'])})
        if actual.get('manual_stop_required'):
            self.record['manual_actions'].append(f'请在{source}命令行页按Ctrl+C，核对ping已停止；助手不会重发')
        if not actual.get('screenshot') or not Path(actual['screenshot']).is_file():
            self.record['missing'].append(f'{stage} {source}→{target} 的现场截图（自动截图未取得）')
        self.flush()
        if actual.get('enter_sent') is False:
            self.record['pings'][-1]['not_submitted'] = True
            self.flush()
            raise RuntimeError(f'{source}→{target} 的ping未提交，尚未发包：'
                               +str(actual.get('error') or actual.get('status'))
                               +'；原始记录：'+str(actual.get('raw_file', folder)))
        self.sleep(1)
        try:
            evidence = self.export(stage+'-'+label, checkpoint,
                                   [{'source': source, 'target': target, 'reachable': expected,
                                     'allow_gateway_arp': stage == 'part2-access' and not expected}],
                                   verifier=(lambda data: check_port_vlan(stage, target, self.hosts, data))
                                   if self.part == 'part1' else
                                   (lambda data: check_routed_test(stage, source, target, self.hosts, data)))
        except EvidenceError as exc:
            row = self.record['pings'][-1]
            row['capture'] = exc.result
            row['broadcast_evidence' if self.part == 'part1' else 'path_evidence'] = exc.result.get('test_verification', {})
            self.flush()
            raise
        self.record['pings'][-1]['capture'] = evidence
        if self.part == 'part1':
            self.check_part1_evidence(self.record['pings'][-1])
        else:
            self.record['pings'][-1]['path_evidence'] = evidence['test_verification']
        if expected and isinstance(received, int) and 0 < received < 4:
            self.record['observations'].append(f'{stage} {source}→{target} 本次接收{received}/4，保留实际丢包统计')
        if stage == 'part2-routing' and matches:
            cross = self.hosts[source]['vlan'] != self.hosts[target]['vlan']
            compared = forwarding_evidence(evidence, self.hosts[source]['ip'], self.hosts[target]['ip'], cross)
            self.record['pings'][-1]['forwarding_evidence'] = compared
            if not any(x['forwarding_observed'] for x in compared):
                self.record['missing'].append(f'{source}→{target} 跨观察点的MAC/TTL'+('及VLAN切换' if cross else '保持')+'对照证据')
        self.record['missing'] += [str(x) for x in evidence.get('missing', [])]
        self.flush()
        if not matches:
            raise RuntimeError(f'{source}→{target} 的实际ping结果待核查，已停止后续配置并保留本轮数据')

    def analyze_phase(self, stage, exported, *, validate=True):
        if self.analyze_fn is None:
            from analyze_capture import analyze
            self.analyze_fn = analyze
        summaries, results = [], []
        for capture in capture_items(exported):
            path = capture.get('window_path') or capture.get('file') or capture.get('path')
            if not path:
                self.record['missing'].append('阶段抓包没有可解析文件路径：'+stage)
                continue
            self.event('离线分析：'+str(capture.get('link', Path(path).name)))
            folder, summary = self.analyze_fn(path, scenario='port-vlan' if self.part == 'part1' else 'inter-vlan',
                                            kind='测试夹具' if self.record['kind'] == '测试夹具' else '实测抓包')
            results.append({'link': capture.get('link'), 'result_directory': str(folder), 'summary': summary})
            summaries.append(summary)
        if not results:
            self.record['missing'].append('阶段抓包分析：'+stage)
        if validate and stage == 'part2-routing':
            self.record['missing'] += validate_protocol_evidence(summaries)
        return results

    def run(self, check_only=False, wait_seconds=0, inspect_only=False):
        self.record['operation'] = 'continuation_inspection' if inspect_only else 'preflight_only' if check_only else 'project_run'
        try:
            if inspect_only:
                self.interactive = False
                self.record['runtime_guard'] = self.guard_fn(plan(self.part)[0][0], self.ports, self.bundle)
                self.connect_captures()
                self.prepare_continuation()
                self.record['status'] = 'continuation_ready'
                return self.folder
            deadline = time.monotonic()+max(0, wait_seconds)
            if check_only:
                self.interactive = False
            while True:
                try:
                    self.prepare()
                    break
                except Exception as exc:
                    if check_only or time.monotonic() >= deadline:
                        raise
                    self.event('等待准备条件：'+str(exc))
                    self.sleep(3)
            if check_only:
                self.record['status'] = 'ready_check_only'
                return self.folder
            state = self.prepare_continuation()
            self.record['status'] = 'running'
            self.flush()
            stages = plan(self.part)
            current_index = [s for s, _ in stages].index(state['stage'])
            for stage_index, (stage, tests) in enumerate(stages):
                reused = [x for x in self.record['pings'] if x['stage'] == stage]
                remaining = [(i, a, b, ok) for i, (a, b, ok) in enumerate(tests, 1)
                             if not any((x['source'], x['target']) == (a, b) for x in reused)]
                earlier = stage_index < current_index
                if earlier:
                    saved = self.history['stages'].get(stage, {})
                    stage_record = {**saved, 'stage': stage, 'configuration': saved.get('configuration', '待补历史配置回读'),
                                    'historical_only': True}
                    for _, a, b, _ in remaining:
                        self.record['missing'].append(f'{stage} {a}→{b} 的历史测试和抓包（当前设备已进入后续阶段）')
                    if not saved.get('after_ping') or not Path(saved['after_ping']).is_dir():
                        self.record['missing'].append(stage+' 发包后的历史交换机表项')
                else:
                    apply = not (stage_index == current_index and state['configuration_present']) or stage == 'part1-default'
                    self.event(('配置并回读：' if apply else '复用当前配置并只读回读：')+stage)
                    initial = self.collect_fn(stage, self.ports, apply=apply, output_root=self.folder/'console', bundle=self.bundle)
                    self.wait_ready(stage)
                    stage_record = {'stage': stage, 'started_at': now(), 'configuration': str(initial),
                                    'configuration_reused': not apply}
                self.record['stages'].append(stage_record)
                exports = [row['capture'] for row in reused]
                if not earlier:
                    start = self.checkpoint(stage) if remaining else None
                    for index, source, target, expected in remaining:
                        self.ping(stage, source, target, expected, index)
                    final = self.collect_fn(stage, self.ports, output_root=self.folder/'console-after', bundle=self.bundle)
                    stage_record['after_ping'] = str(final)
                    if start:
                        sources = getattr(self.captures, 'sources', {})
                        rebound = any(sources.get(link, {}).get('path') != item.get('path')
                                      for link, item in start.get('captures', {}).items())
                        if rebound:
                            stage_record['aggregate_note'] = '阶段内自动换至活动捕获；采用各次已核验的独立窗口，保留原阶段检查点。'
                            exports += [row['capture'] for row in self.record['pings'] if row['stage'] == stage and row not in reused]
                        else:
                            captures = self.export(stage, start, optional=True)
                            if captures.get('status') == 'complete' and not captures.get('missing'):
                                stage_record['captures'] = captures
                                exports.append(captures)
                            else:
                                stage_record['aggregate_note'] = '阶段汇总窗口不可用；采用各次已通过核验的独立窗口。'
                                stage_record['aggregate_attempt'] = captures
                                exports += [row['capture'] for row in self.record['pings'] if row['stage'] == stage and row not in reused]
                                self.event(stage_record['aggregate_note'])
                    stage_record['finished_at'] = now()
                stage_record['reused_ping_captures'] = [row['capture'] for row in reused]
                stage_record['analysis'] = [item for exported in exports
                    for item in self.analyze_phase(stage, exported, validate=False)]
                if stage == 'part2-routing':
                    self.record['missing'] += validate_protocol_evidence([item['summary'] for item in stage_record['analysis']])
                self.flush()
            order = {(s, a, b): i for i, (s, a, b, _) in enumerate(
                (s, a, b, ok) for s, tests in stages for a, b, ok in tests)}
            self.record['pings'].sort(key=lambda row: order[(row['stage'], row['source'], row['target'])])
            self.record['missing'] = list(dict.fromkeys(self.record['missing']))
            self.record['status'] = 'evidence_pending' if self.record['missing'] else 'completed'
            self.audit_collection()
            self.event('本轮自动操作结束，实际记录已填写；'+STATUS_LABELS[self.record['status']])
        except KeyboardInterrupt:
            self.record['status'] = 'interrupted'
            self.record['manual_actions'].append('请核对PC是否仍有ping在运行，必要时在PC页Ctrl+C停止')
            raise
        except Exception as exc:
            self.record.update(status='needs_attention', error=str(exc))
            (self.folder/'diagnostic.txt').write_text(traceback.format_exc(), encoding='utf-8')
            self.event('已在当前步骤停止：'+str(exc))
        finally:
            self.record['finished_at'] = now()
            if not check_only and not inspect_only:
                self.audit_collection()
            self.flush()
        return self.folder


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('part', choices=EXPERIMENTS)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--capture-map', type=Path, help='本地JSON文件：链路名称到活动抓包文件的对应关系')
    checking = parser.add_mutually_exclusive_group()
    checking.add_argument('--check', action='store_true', help='只核对运行条件，不配置、不ping')
    checking.add_argument('--inspect', action='store_true', help='只读核对现有配置、抓包和接续位置，不向PC发命令')
    parser.add_argument('--repeat-current', action='store_true', help='按当前配置阶段补采流量，另存新记录；保留已完成的较早阶段')
    parser.add_argument('--plan', action='store_true', help='仅显示操作计划，不读取窗口或连接设备')
    parser.add_argument('--wait', type=float, default=90, help='等候设备/必要PC就绪的秒数，默认90')
    args = parser.parse_args(argv)
    if args.plan:
        print(json.dumps({'kind': '操作计划，非实测', 'part': args.part, 'required_pc_pages': required_sources(args.part),
                          'stages': plan(args.part)}, ensure_ascii=False, indent=2))
        return 0
    mapping = json.loads(args.capture_map.read_text(encoding='utf-8')) if args.capture_map else None
    if args.repeat_current and (args.check or args.inspect):
        parser.error('--repeat-current 用于实际补采，不能与只读检查一起使用')
    runner = ProjectRunner(args.part, args.bundle, mapping=mapping, interactive=not (args.check or args.inspect),
                           repeat_current=args.repeat_current)
    if args.inspect:
        print('只读识别当前工程、交换机配置、已有抓包和接续位置；本次不向PC发命令。')
    else:
        print('请打开当前批次的工程并启动设备；若提示PC窗口未准备好，再打开相应PC命令行页：'+', '.join(required_sources(args.part)))
        if args.part == 'part1':
            print('四台PC均回读参数，仅PC1发起ping。自动采集后按 collection-checklist.json 核对数据，现场补拍另列清单。')
        else:
            print('四台PC均回读参数；先采集初始失败测试，再采集路由后的五组测试。自动数据与现场补拍分别核对。')
        print('已有抓包自动按实际桥MAC、端口和持续写入情况核对；缺少的逐条提示开启，已核验的历史测试自动复用。')
    folder = runner.run(args.check, wait_seconds=0 if args.check or args.inspect else args.wait, inspect_only=args.inspect)
    if not (args.check or args.inspect):
        automatic = runner.record.get('collection_checklist', {}).get('automatic_status')
        label = '第一部分' if args.part == 'part1' else '第二部分'
        if automatic == 'complete':
            print(label+'自动数据已收齐并通过核对（6/6组）；现场补拍按本轮清单核对。')
        else:
            key = 'broadcast_evidence' if args.part == 'part1' else 'path_evidence'
            count = sum(row.get('matches_expected') is True
                        and row.get(key, {}).get('status') == 'verified'
                        for row in runner.record['pings'])
            print(f'{label}自动数据尚未收齐，已有{count}/6组测试核验通过；停止原因与待补项见本轮记录。')
    print('本轮目录：'+str(folder))
    return 0 if runner.record['status'] in ('completed', 'ready_check_only', 'continuation_ready') else 1


if __name__ == '__main__':
    sys.exit(main())
