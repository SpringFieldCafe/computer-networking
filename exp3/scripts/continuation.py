"""只读识别当前配置，并从本地原始记录核验可继续使用的单次测试。"""
import copy
import hashlib
import json
from pathlib import Path
import re

import collect_switches as collector
from capture_workflow import CaptureError, CaptureSession, analyze_frames, capture_window, parse_capture
from lab_spec import EXPERIMENTS
from pc_console import parse_ipconfig, parse_ping, PROMPT
from part1_evidence import check_port_vlan
from part2_evidence import check_routed_test


def inspect_configuration(part, query, output):
    devices = {}
    for name, port in EXPERIMENTS[part]['switches'].items():
        answers = query(port, ['display port vlan', 'display vlan', 'display ip interface brief'],
                        Path(output)/(name+'.txt'))
        answers = {k: collector.normalize_console(v) for k, v in answers.items()}
        rows = {}
        for line in answers['display port vlan'].splitlines():
            m = re.match(r'^\s*(?:Ethernet|Eth)0/0/(\d+)\s+(access|hybrid|trunk)\s+(\d+)\s+(.+?)\s*$', line, re.I)
            if m:
                rows[int(m[1])] = {'mode': m[2].lower(), 'pvid': int(m[3]),
                                  'allowed': sorted(collector.vlan_set('vlan '+m[4]))}
        vlans = {int(v) for v in re.findall(r'(?im)^\s*(\d+)\s+(?:common|super|sub)\b', answers['display vlan'])}
        vlanifs = {int(v): address for v, address in re.findall(
            r'(?im)^\s*Vlanif\s*(\d+)\s+(\S+)', answers['display ip interface brief'])}
        if not rows or 1 not in vlans:
            raise ValueError(f'{name} 的端口/VLAN 回读不完整，尚未更改设备')
        devices[name] = {'ports': rows, 'vlans': sorted(vlans), 'vlanifs': vlanifs}

    def port(name, number, mode, pvid):
        row = devices[name]['ports'].get(number, {})
        return row.get('mode') in mode and row.get('pvid') == pvid

    def default(name, ports):
        return (devices[name]['vlans'] == [1] and not (set(devices[name]['vlanifs'])-{1})
                and all(port(name, p, ('access', 'hybrid'), 1)
                        and not devices[name]['ports'][p]['allowed'] for p in ports))

    def trunk(name, ports):
        return ({100, 200}.issubset(devices[name]['vlans'])
                and all(port(name, p, ('trunk',), 1)
                        and {100, 200}.issubset(devices[name]['ports'][p]['allowed']) for p in ports))

    if part == 'part1':
        if default('S1', range(1, 23)):
            stage, present = 'part1-default', True
        elif (2 in devices['S1']['vlans'] and not (set(devices['S1']['vlanifs'])-{1})
              and all(port('S1', p, ('access',), 2) for p in range(13, 23))
              and all(port('S1', p, ('access', 'hybrid'), 1) for p in range(1, 13))):
            stage, present = 'part1-vlan2', True
        else:
            raise ValueError('第一部分当前配置与默认/VLAN2阶段均不一致，请核对保存的回读')
    else:
        access = {name: (port(name, 1, ('access',), 100) and port(name, 2, ('access',), 200)
                         and trunk(name, (3,)) and not (set(devices[name]['vlanifs'])-{1}))
                  for name in ('S2', 'S3')}
        if not all(access[n] or default(n, (1, 2, 3)) for n in access):
            raise ValueError('S2/S3 当前端口或网关配置与实验阶段不一致，请核对保存的回读')
        if default('S1', (1, 2)):
            stage, present = 'part2-access', all(access.values())
        elif trunk('S1', (1, 2)):
            gateways = devices['S1']['vlanifs']
            routed = all(gateways.get(v) == f'192.168.{v}.254/24' for v in (100, 200))
            if set(gateways)-{1, 100, 200} or (set(gateways) & {100, 200} and not routed):
                raise ValueError('S1 已有的 Vlanif 地址与实验要求不一致，请核对保存的回读')
            stage, present = 'part2-routing', routed and all(access.values())
        else:
            raise ValueError('S1 当前配置与默认/trunk/Vlanif阶段均不一致，请核对保存的回读')
    return {'stage': stage, 'configuration_present': present, 'devices': devices,
            'scope': '只读回读；当前配置与历史通信结果分别核验'}


def _local_file(value, local):
    path = Path(value).resolve()
    if not path.is_relative_to(Path(local).resolve()) or not path.is_file():
        raise ValueError('历史证据文件缺失或位于 local 目录之外')
    return path


def _saved_command(actual, local):
    raw = _local_file(actual['raw_file'], local)
    saved = json.loads(raw.with_suffix('.json').read_text(encoding='utf-8'))
    immutable = ('command', 'source', 'process_id', 'raw_text', 'before_text', 'after_text', 'identity_record')
    if any(saved.get(k) != actual.get(k) for k in immutable):
        raise ValueError('历史运行记录与原始命令记录不一致')
    before, after = saved['before_text'], saved['after_text']
    if (not saved.get('boundary_verified') or not saved.get('enter_sent') or saved.get('manual_stop_required')
            or saved.get('status') not in ('completed', 'unrecognized_output')
            or not after.startswith(before) or after[len(before):] != saved['raw_text']
            or not PROMPT.search(saved['raw_text'])):
        raise ValueError('历史命令尚未完整结束或原文边界未核对')
    expected = '=== BEFORE (原文) ===\n'+before+'\n=== AFTER (原文) ===\n'+after
    if raw.read_bytes().decode('utf-8') != expected:
        raise ValueError('原始文本与保存的前后回显不一致')
    return saved


def _capture(evidence, hosts, links, bindings, local, row, kind):
    result = copy.deepcopy(evidence)
    items = result.get('capture_evidence', {})
    if result.get('status') != 'complete' or result.get('missing') or set(items) != set(links):
        raise ValueError('历史单次测试的抓包窗口不完整')
    for link, item in items.items():
        archive = item['source']
        binding = bindings[link]
        if (archive.get('capture_pid') != binding.get('pid')
                or Path(archive['path']).resolve() != Path(binding['path']).resolve()):
            raise ValueError('历史抓包窗口的来源与已确认链路不一致')
        raw = _local_file(archive['raw_copy'], local).read_bytes()
        window = _local_file(item['window_path'], local).read_bytes()
        if (hashlib.sha256(raw).hexdigest() != archive['sha256']
                or hashlib.sha256(window).hexdigest() != item['window_sha256']):
            raise ValueError('历史抓包哈希不符')
        parsed = parse_capture(raw)
        payload, frames = capture_window(parsed, item['start_offset'], item['end_offset'])
        if payload != window:
            raise ValueError('历史抓包窗口与原始偏移不符')
        item['analysis'] = analyze_frames(frames, hosts, '测试夹具' if kind == '测试夹具' else '历史实测原包重新核验')
    validator = object.__new__(CaptureSession)
    validator.hosts = hosts
    _, gaps = validator._check_expectations(items, [{'source': row['source'], 'target': row['target'],
        'reachable': row['expected'], 'allow_gateway_arp': row['stage'] == 'part2-access' and not row['expected']}])
    if gaps:
        raise ValueError('历史抓包尚缺本次测试所需的请求/应答')
    proof = (check_port_vlan(row['stage'], row['target'], hosts, result) if row['stage'].startswith('part1-')
             else check_routed_test(row['stage'], row['source'], row['target'], hosts, result))
    if proof['missing']:
        raise ValueError('历史测试必要观察点核验未通过：'+'；'.join(proof['missing']))
    return result


def _binding_matches(previous, current):
    keys = ('path', 'pid', 'started_at')
    # 自动换绑只放宽活动文件身份；工程进程、命令原文和原包仍逐项核验。
    return any(all(previous.get(k) and previous.get(k) == source.get(k) for k in keys)
               for source in [current, *current.get('previous_captures', [])])


def verified_history(root, part, bundle, hosts, kind, guard, captures, tests, current_folder):
    """核验同一工程、捕获身份或换绑记录、命令原文及原包后复用测试。"""
    local = Path(root)/'local'
    current = {x['link']: x for x in captures}
    expected = {(s, a, b): ok for s, a, b, ok in tests}
    rejected = []
    owners = lambda g: sorted((x.get('Port'), x.get('PID'), x.get('Name')) for x in g.get('console_owners', []))
    for path in sorted((local/'runs').glob('*-'+part+'/run.json'), reverse=True):
        if path.parent == current_folder:
            continue
        try:
            d = json.loads(path.read_text(encoding='utf-8'))
            if (d.get('part') != part or d.get('kind') != kind or d.get('operation') != 'project_run'
                    or Path(d.get('bundle', '')).resolve() != Path(bundle).resolve()
                    or not d.get('pings') or owners(d.get('runtime_guard', {})) != owners(guard)
                    or d.get('runtime_guard', {}).get('device_ids') != guard.get('device_ids')):
                continue
            bindings = {x['link']: x for x in d.get('capture_discovery', {}).get('captures', [])}
            if set(bindings) != set(current) or not bindings:
                continue
            stages = {x['stage']: x for x in d.get('stages', [])}
            verified = []
            for row in d['pings']:
                key = (row.get('stage'), row.get('source'), row.get('target'))
                if key not in expected or row.get('expected') is not expected[key]:
                    continue
                try:
                    row_bindings = {x['link']: x for x in row.get('capture_bindings', list(bindings.values()))}
                    if set(row_bindings) != set(current) or any(not _binding_matches(row_bindings[k], current[k]) for k in current):
                        raise ValueError('历史捕获身份与当前绑定及自动换绑记录不一致')
                    stage = stages[row['stage']]
                    folder = _local_file(Path(stage['configuration'])/'manifest.json', local).parent
                    config = json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
                    if config.get('status') != 'configuration_verified' or config.get('stage') != row['stage']:
                        raise ValueError('历史阶段的配置回读未通过')
                    for name in EXPERIMENTS[part]['switches']:
                        log = _local_file(folder/(name+'.txt'), local)
                        if (not config.get('devices', {}).get(name, {}).get('configuration_ok')
                                or hashlib.sha256(log.read_bytes()).hexdigest() != config.get('files', {}).get(log.name)):
                            raise ValueError('历史配置回读文件或哈希不符')
                    actual = _saved_command(row['actual'], local)
                    if actual.get('source') != row['source'] or actual.get('process_id') not in {
                            x.get('PID') for x in guard.get('console_owners', [])}:
                        raise ValueError('历史测试的源PC或进程不符')
                    identity_path = _local_file(actual['identity_record'], local)
                    identity = json.loads(identity_path.with_suffix('.json').read_text(encoding='utf-8'))
                    _saved_command(identity, local)
                    host = hosts[row['source']]
                    parsed_identity = parse_ipconfig(identity['raw_text'], host)
                    if not all(parsed_identity[k] for k in ('verified_ip', 'verified_mac', 'verified_mask', 'verified_gateway')):
                        raise ValueError('历史源PC身份与当前工程不一致')
                    command = f'ping {hosts[row["target"]]["ip"]} -c 4 -w 1000'
                    if (actual.get('command') != command or
                            not actual['raw_text'].startswith((command+'\r', command+'\n'))):
                        raise ValueError('历史测试命令与目标不一致')
                    parsed = parse_ping(actual['raw_text'], hosts[row['target']]['ip'], 4,
                                        source_ip=host['ip'], gateway_ip=host.get('gateway'))
                    if parsed['unknown'] or parsed['sent'] != 4 or (parsed['received'] > 0) is not expected[key]:
                        raise ValueError('历史ping原文解析后仍待核查或结果不符合预期')
                    fresh = copy.deepcopy(row)
                    fresh['capture'] = _capture(row['capture'], hosts, current, row_bindings, local, row, kind)
                    fresh['actual'] = {**actual, **parsed, 'status': 'completed',
                                       'previous_parse_status': actual['status']}
                    fresh.update(matches_expected=True, reused_from=str(path),
                                 reused_record_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                    verified.append(fresh)
                except (KeyError, ValueError, OSError, CaptureError, TypeError) as exc:
                    rejected.append({'run': str(path), 'test': key, 'reason': str(exc)})
            if verified:
                return {'source': str(path), 'pings': verified, 'stages': stages, 'rejected': rejected}
        except (KeyError, ValueError, OSError, CaptureError, TypeError) as exc:
            rejected.append({'run': str(path), 'reason': str(exc)})
    return {'source': None, 'pings': [], 'stages': {}, 'rejected': rejected}
