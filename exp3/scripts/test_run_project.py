"""以临时工程和依赖注入检验阶段编排；不启动UI、不连接设备、不发真实ping。"""
import json
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_project as r
from test_part1_evidence import fixture_windows
from test_part2_evidence import fixture_windows as part2_windows
from lab_spec import EXPERIMENTS
from prepare_topology import generate_bundle
from prepare_topology import read_topology, SAVED_PC_DEFAULTS
from lab_spec import TOPOLOGY_FILES
import hashlib
import xml.etree.ElementTree as ET


def protocol_summary():
    """只供本文件使用的协议测试夹具，绝不标作eNSP实测。"""
    return {
        'data_kind': '测试夹具',
        'icmp_echo_groups': [
            {'vlan_relation': relation, 'matched_pairs': 4}
            for relation in ('same_vlan', 'cross_vlan')],
        'arp_groups': [
            {'requester_ip': a, 'target_ip': b, 'matched_pairs': 1}
            for a, b in (
                ('192.168.100.1', '192.168.100.3'),
                ('192.168.100.1', '192.168.100.254'),
                ('192.168.200.254', '192.168.200.2'))],
    }


def forwarding_frames(hosts):
    """构造两观察点ICMP请求；内容仅为编排验收的测试输入。"""
    result = {'S1-S2': [], 'S1-S3': []}
    for index, (a, b) in enumerate((('PC1', 'PC3'), ('PC3', 'PC1'),
                                   ('PC1', 'PC2'), ('PC2', 'PC1'), ('PC1', 'PC4')), 1):
        source, target = hosts[a], hosts[b]
        cross = source['vlan'] != target['vlan']
        for point, link in enumerate(result):
            result[link].append({
                'source_ip': source['ip'], 'destination_ip': target['ip'],
                'icmp_type': 8, 'icmp_complete': True, 'icmp_id': index,
                'icmp_seq': 1, 'icmp_payload_hex': '746573742066697874757265',
                'source_frame': index*10+point,
                'ip_ttl': 64-point if cross else 64,
                'source_mac': '02:00:00:00:00:01' if not point or not cross else '02:00:00:00:00:fe',
                'destination_mac': '02:00:00:00:00:fe' if not point or not cross else '02:00:00:00:00:02',
                'vlan_tags': [{'vlan': source['vlan'] if not point else target['vlan']}],
            })
    return result


class FakePC:
    def __init__(self, owner, hosts, harness):
        self.owner, self.hosts, self.h = owner, hosts, harness

    def probe(self, names, output_dir):
        self.h.events.append(('probe', tuple(names)))
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        return {'status': self.h.probe_status, 'kind': '测试夹具', 'hosts': {
            name: {'observed_ip': self.hosts[name]['ip'], 'observed_mask': self.hosts[name]['mask'],
                   'observed_gateway': self.hosts[name]['gateway'], 'observed_mac': self.hosts[name]['mac'],
                   'verified_ip': True, 'verified_mac': True, 'verified_mask': True, 'verified_gateway': True}
            for name in names}}

    def clear_arp(self, source, output_dir):
        self.h.events.append(('clear_pc', self.h.stage, source))
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        (Path(output_dir)/'arp.txt').write_text('TEST FIXTURE arp -d *\narp -a\n', encoding='utf-8')
        return {'status': 'completed', 'verified_clear': self.h.arp_clear}

    def ping(self, source, ip, count, output_dir):
        target = next(n for n, host in self.hosts.items() if host['ip'] == ip)
        self.h.events.append(('ping', self.h.stage, source, target, count))
        folder = Path(output_dir)
        folder.mkdir(parents=True, exist_ok=True)
        (folder/'ping.txt').write_text('TEST FIXTURE: NOT A REAL PING\n', encoding='utf-8')
        expected = next(ok for stage, tests in r.plan(self.h.part) if stage == self.h.stage
                        for a, b, ok in tests if (a, b) == (source, target))
        actual = {'status': 'completed', 'sent': count, 'received': count if expected else 0,
                  'unknown': False, 'source': '测试夹具'}
        if self.h.screenshots:
            # 本文件只验证字段编排，不生成或冒充真实现场截图。
            actual['screenshot'] = str(folder/'test-fixture-screenshot.png')
            Path(actual['screenshot']).write_bytes(b'TEST FIXTURE screenshot path; not a real image')
        if self.h.ping_override is not None:
            actual.update(self.h.ping_override)
        return actual


class FakeCapture:
    def __init__(self, links, hosts, output, harness, **kwargs):
        self.links, self.hosts, self.output, self.h = links, hosts, Path(output), harness
        self.output.mkdir(parents=True, exist_ok=True)
        self.h.capture_kwargs = kwargs
        self.export_number = 0

    def discover(self):
        self.h.events.append(('discover',))
        return {'status': self.h.discovery_status, 'needs_input': self.h.discovery_status != 'ready',
                'captures': [{'link': link} for link in self.links]}

    def enroll_missing(self, progress, input_fn=None):
        self.h.events.append(('enroll',))
        raise AssertionError('非交互或check模式不应请求抓包注册')

    def checkpoint(self, label):
        self.h.events.append(('checkpoint', label))
        if self.h.fail_checkpoint and (self.h.fail_checkpoint == '*' or self.h.fail_checkpoint in label):
            return {'status': 'needs_attention', 'missing': ['TEST FIXTURE capture checkpoint missing']}
        return {'status': 'ready', 'token': 'test-token-'+label}

    def export_phase(self, label, checkpoint, expectations=None):
        self.export_number += 1
        self.h.events.append(('export', label))
        self.h.export_expectations.append((label, expectations))
        if self.h.export_error:
            raise RuntimeError('TEST FIXTURE capture rotation failure')
        if self.h.stage_export_error and not expectations:
            raise RuntimeError('TEST FIXTURE aggregate window rotated')
        windows = {}
        if self.h.part == 'part1' and expectations:
            windows = fixture_windows(self.hosts, self.h.stage, expectations[0]['target'])
        if self.h.part == 'part2':
            source, target = ((expectations[0]['source'], expectations[0]['target']) if expectations else ('PC1', 'PC2'))
            windows = part2_windows(self.hosts, self.h.stage, source, target)
        if expectations and (self.export_number <= self.h.delay_exports or self.h.part2_gap and self.h.stage == 'part2-routing'):
            link = ('S3-PC3' if self.h.part2_gap else 'S2-PC1') if self.h.part == 'part2' else 'S1-PC4'
            from capture_workflow import analyze_frames, parse_capture
            from test_capture_workflow import pcap_header
            windows[link] = {'raw': pcap_header(), 'analysis': analyze_frames(parse_capture(pcap_header()).frames)}
        items = {}
        for link in self.links:
            window = self.output/(label+f'-attempt{self.export_number}-'+link+'.pcap')
            window.write_bytes(windows[link]['raw'] if windows else b'TEST FIXTURE: NOT A REAL CAPTURE')
            items[link] = {'link': link, 'window_path': str(window),
                           'window_sha256': hashlib.sha256(window.read_bytes()).hexdigest(),
                           'source': {'raw_copy': str(window), 'sha256': hashlib.sha256(window.read_bytes()).hexdigest()},
                           'analysis': windows[link]['analysis'] if windows else {'frames': []}}
        if self.h.part1_gap and windows:
            items['S1-PC4']['analysis']['frames'] = []
        return {'status': self.h.export_status, 'capture_evidence': items,
                'missing': list(self.h.capture_missing)}


class Harness:
    def __init__(self, root, bundle, part):
        self.root, self.bundle, self.part = root, bundle, part
        self.events, self.stage = [], None
        self.probe_status = self.discovery_status = 'ready'
        self.export_status = 'complete'
        self.arp_clear = self.screenshots = True
        self.fail_checkpoint = self.ping_override = self.analyzer_summary = None
        self.export_error = self.guard_error = self.query_down = False
        self.stage_export_error = False
        self.capture_missing, self.capture_kwargs, self.export_expectations = [], {}, []
        self.part1_gap = False
        self.part2_gap = False
        self.delay_exports = 0
        self.start_stage = r.plan(part)[0][0]
        self.configuration_present = part == 'part1'

    def inspect(self, part, query, output):
        self.events.append(('inspect', self.start_stage))
        return {'stage': self.start_stage, 'configuration_present': self.configuration_present}

    def guard(self, stage, ports, bundle):
        self.events.append(('guard', stage))
        if self.guard_error:
            raise RuntimeError('TEST FIXTURE wrong project')
        return {'console_owners': [{'PID': 123}], 'kind': '测试夹具'}

    def collect(self, stage, ports, apply=False, output_root=None, bundle=None):
        self.events.append(('collect', stage, apply))
        self.stage = stage
        path = Path(output_root)/stage
        path.mkdir(parents=True, exist_ok=True)
        files = {}
        for name in EXPERIMENTS[self.part]['switches']:
            log = path/(name+'.txt')
            log.write_text('TEST FIXTURE console log, not a real device output', encoding='utf-8')
            files[log.name] = hashlib.sha256(log.read_bytes()).hexdigest()
        (path/'manifest.json').write_text(json.dumps({'kind': '测试夹具', 'stage': stage,
            'status': 'configuration_verified', 'files': files,
            'devices': {name: {'configuration_ok': True} for name in EXPERIMENTS[self.part]['switches']}}), encoding='utf-8')
        return path

    def query(self, port, commands, output):
        self.events.append(('query', port, tuple(commands)))
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        physical = '\n'.join(f'Ethernet0/0/{p} up up 0% 0% 0 0' for p in range(1, 23))
        stp = '\n'.join(f'0 Ethernet0/0/{p} DESI FORWARDING NONE' for p in range(1, 23))
        brief = 'Vlanif100 192.168.100.254/24 up up\nVlanif200 192.168.200.254/24 up up'
        if self.query_down:
            physical = physical.replace('up up', 'down down')
            stp = stp.replace('FORWARDING', 'DISCARDING')
            brief = brief.replace('up up', 'down down')
        answers = {'display interface brief': physical, 'display stp brief': stp,
                   'display stp': f'CIST Bridge :32768.0200-0000-{port:04x}',
                   'display ip interface brief': brief,
                   'reset arp dynamic': '<S1>', 'display arp': 'IP ADDRESS MAC ADDRESS EXPIRE(M) TYPE INTERFACE VPN-INSTANCE\nTotal:0'}
        responses = {command: answers[command] for command in commands}
        path.write_text('TEST FIXTURE\n'+json.dumps(responses), encoding='utf-8')
        return responses

    def analyze(self, path, **kwargs):
        self.events.append(('analyze', str(path), kwargs['scenario'], kwargs['kind']))
        summary = self.analyzer_summary if self.analyzer_summary is not None else protocol_summary()
        output = Path(path).parent/'test-fixture-analysis'
        output.mkdir(exist_ok=True)
        (output/'运行记录.json').write_text(json.dumps({'status': 'success', 'kind': '测试夹具'}), encoding='utf-8')
        (output/'字段.csv').write_text('TEST FIXTURE CSV', encoding='utf-8')
        (output/'汇总.json').write_text(json.dumps(summary), encoding='utf-8')
        return output, summary

    def runner(self, **kwargs):
        return r.ProjectRunner(self.part, self.bundle,
            pc_factory=lambda owner, hosts: FakePC(owner, hosts, self),
            capture_factory=lambda links, hosts, output, **kw: FakeCapture(links, hosts, output, self, **kw),
            collect_fn=self.collect, guard_fn=self.guard, query_fn=self.query,
            analyze_fn=self.analyze, progress=lambda value: None, sleep=lambda seconds: None,
            kind='测试夹具', interactive=False, inspect_fn=self.inspect, **kwargs)

    def pings(self):
        return [event for event in self.events if event[0] == 'ping']

    def applied(self):
        return [event[1] for event in self.events if event[0] == 'collect' and event[2]]


class RunnerTests(unittest.TestCase):
    def test_core_arp_rate_limit_waits_and_keeps_both_readbacks(self):
        h = self.harness('part2')
        runner = h.runner()
        warning = ('Warning: The interval for running the reset arp command is at least '
                   '20 seconds. Please retry later.')
        pending = '192.168.100.1 0200-0000-0001 20 D-0 Eth0/0/1\nTotal:1 Dynamic:1'
        calls, sequence = [], []

        def query(port, commands, output):
            sequence.append('query')
            answers = h.query(port, commands, output)
            if not calls:
                answers.update({'reset arp dynamic': warning, 'display arp': pending})
            Path(output).write_text('TEST FIXTURE\n'+json.dumps(answers), encoding='utf-8')
            calls.append(Path(output))
            return answers

        runner.query_fn = query
        runner.sleep = lambda seconds: sequence.append(('wait', seconds))
        runner.clear_core_arp('04-PC2-PC1')
        self.assertEqual(sequence, ['query', ('wait', 21), 'query'])
        self.assertEqual(len(set(calls)), 2)
        self.assertIn(warning, calls[0].read_text(encoding='utf-8'))
        self.assertIn('Total:0', calls[1].read_text(encoding='utf-8'))
        self.assertEqual(h.pings(), [])

    def test_core_arp_rate_limit_still_waits_when_readback_is_empty(self):
        h = self.harness('part2')
        runner = h.runner()
        calls, waits = [], []

        def query(port, commands, output):
            answers = h.query(port, commands, output)
            if not calls:
                answers['reset arp dynamic'] = ('Warning: The interval for running the reset arp command '
                                                'is at least 20 seconds. Please retry later.')
            calls.append(output)
            return answers

        runner.query_fn, runner.sleep = query, waits.append
        runner.clear_core_arp('05-PC1-PC4')
        self.assertEqual(waits, [21])
        self.assertEqual(len(calls), 2)

    def test_core_arp_repeated_rate_limit_stops_without_a_third_reset(self):
        h = self.harness('part2')
        runner = h.runner()
        calls, waits = [], []

        def query(port, commands, output):
            answers = h.query(port, commands, output)
            answers['reset arp dynamic'] = ('Warning: The interval for running the reset arp command '
                                            'is at least 20 seconds. Please retry later.')
            calls.append(output)
            return answers

        runner.query_fn, runner.sleep = query, waits.append
        with self.assertRaisesRegex(RuntimeError, '本次ping尚未发送'):
            runner.clear_core_arp('04-PC2-PC1')
        self.assertEqual(len(calls), 2)
        self.assertEqual(waits, [21])
        self.assertEqual(h.pings(), [])

    def test_core_arp_remaining_host_entry_stops_without_rate_limit_retry(self):
        h = self.harness('part2')
        runner = h.runner()
        waits = []

        def query(port, commands, output):
            answers = h.query(port, commands, output)
            answers['display arp'] = '192.168.100.1 0200-0000-0001 20 D-0 Eth0/0/1'
            return answers

        runner.query_fn, runner.sleep = query, waits.append
        with self.assertRaisesRegex(RuntimeError, '仍有实验主机表项'):
            runner.clear_core_arp('04-PC2-PC1')
        self.assertEqual(waits, [])

    def test_part2_has_four_pc_parameters_six_path_proofs_and_collection_checklist(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete', runner.record['missing'])
        self.assertEqual(set(runner.record['pc_probe']['hosts']), {'PC1', 'PC2', 'PC3', 'PC4'})
        self.assertTrue(all(row['path_evidence']['status'] == 'verified' for row in runner.record['pings']))
        self.assertTrue((runner.folder/'collection-checklist.json').is_file())
        self.assertTrue((runner.folder/'project-source'/TOPOLOGY_FILES['part2']).is_file())
        self.assertTrue(h.capture_kwargs['automatic_identity'])
        self.assertTrue(runner.record['manual_checklist'])

    def test_part2_unverified_pc4_prevents_all_configuration_and_pings(self):
        h = self.harness('part2')
        original = FakePC.probe
        def probe(pc, names, output_dir):
            result = original(pc, names, output_dir)
            result['hosts']['PC4']['verified_gateway'] = False
            return result
        with patch.object(FakePC, 'probe', probe):
            runner = h.runner()
            runner.run()
        self.assertEqual(h.pings(), [])
        self.assertEqual(h.applied(), [])
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_part2_missing_target_capture_halts_after_first_routed_test(self):
        h = self.harness('part2')
        h.part2_gap = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(len(h.pings()), 2)
        row = runner.record['pings'][-1]
        self.assertEqual(row['path_evidence']['status'], 'incomplete')
        self.assertTrue(any('S3-PC3' in gap for gap in row['path_evidence']['missing']))
        self.assertEqual(len(row['capture']['export_attempts']), 4)
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_capture_flush_delay_rereads_original_checkpoint_without_new_ping(self):
        for part in ('part1', 'part2'):
            with self.subTest(part=part):
                h = self.harness(part)
                h.delay_exports = 2
                runner = h.runner()
                runner.run()
                self.assertEqual(runner.record['status'], 'completed', runner.record['missing'])
                self.assertEqual(len(h.pings()), 6)
                attempts = runner.record['pings'][0]['capture']['export_attempts']
                self.assertEqual(len(attempts), 3)
                label = r.plan(part)[0][0]+'-01-PC1-PC2'
                exports = [event for event in h.events if event[0] == 'export' and event[1] == label]
                self.assertEqual(len(exports), 3)
                link = 'S1-PC4' if part == 'part1' else 'S2-PC1'
                self.assertEqual(len(list((runner.folder/'captures').glob(label+'-attempt*-'+link+'.pcap'))), 3)

    def test_part2_collection_rechecks_raw_bytes_and_three_switch_logs(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete')
        path = Path(runner.record['stages'][1]['after_ping'])/'S3.txt'
        path.write_bytes(path.read_bytes()+b'CHANGED TEST FIXTURE')
        runner.audit_collection()
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_part2_collection_rejects_packet_analysis_flags_without_original_bytes(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        item = runner.record['pings'][1]['capture']['capture_evidence']['S3-PC3']
        from test_capture_workflow import pcap_header
        raw = pcap_header()
        Path(item['window_path']).write_bytes(raw)
        item['window_sha256'] = item['source']['sha256'] = hashlib.sha256(raw).hexdigest()
        # 即使原有analysis和path_evidence仍写verified，也要从空包重新核验。
        runner.audit_collection()
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_part2_screenshots_remain_separate_from_verified_automatic_data(self):
        h = self.harness('part2')
        h.screenshots = False
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete')
        self.assertEqual(len(h.pings()), 6)

    def test_optional_stage_aggregate_failure_uses_all_verified_individual_windows(self):
        h = self.harness('part2')
        h.stage_export_error = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'completed', runner.record['missing'])
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete')
        self.assertEqual(len(h.pings()), 6)
        self.assertTrue(all(stage.get('aggregate_note') for stage in runner.record['stages']))
        self.assertEqual(len(runner.record['stages'][1]['analysis']), 30)

    def test_rebinding_between_pings_keeps_separate_test_windows(self):
        h = self.harness('part2')
        original = FakeCapture.checkpoint
        def checkpoint(captures, label):
            result = original(captures, label)
            if not hasattr(captures, 'sources'):
                captures.sources = {link: {'link': link, 'path': str(captures.output/('old-'+link)), 'pid': 100+i,
                                           'started_at': '2026-01-01T00:00:00Z'} for i, link in enumerate(captures.links)}
            if label in ('part2-access', 'part2-routing'):
                result['captures'] = {link: dict(item) for link, item in captures.sources.items()}
            elif label.startswith('part2-access-'):
                captures.sources = {link: {**item, 'path': str(captures.output/('new-'+link))} for link, item in captures.sources.items()}
            return result
        with patch.object(FakeCapture, 'checkpoint', checkpoint):
            runner = h.runner()
            runner.run()
        self.assertEqual(runner.record['status'], 'completed', runner.record['missing'])
        self.assertTrue(runner.record['stages'][0].get('aggregate_note'))
        self.assertFalse(any(x == ('export', 'part2-access') for x in h.events))

    def test_existing_access_configuration_is_reused(self):
        h = self.harness('part2')
        h.configuration_present = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'completed')
        self.assertEqual(h.applied(), ['part2-routing'])
        self.assertTrue(runner.record['stages'][0]['configuration_reused'])

    def test_verified_access_ping_is_not_sent_again(self):
        h = self.harness('part2')
        old = h.runner()
        old.run()
        history = {'source': str(old.folder/'run.json'), 'pings': copy.deepcopy(old.record['pings'][:1]),
                   'stages': {x['stage']: x for x in old.record['stages']}, 'rejected': []}
        h.events.clear()
        h.configuration_present = True
        runner = h.runner()
        with patch.object(r, 'verified_history', return_value=history):
            runner.run()
        self.assertEqual(len(h.pings()), 5)
        self.assertTrue(all(x[1] == 'part2-routing' for x in h.pings()))
        self.assertEqual(len(runner.record['pings']), 6)
        self.assertEqual(h.applied(), ['part2-routing'])

    def test_routed_device_is_not_reset_and_missing_baseline_stays_pending(self):
        h = self.harness('part2')
        h.start_stage, h.configuration_present = 'part2-routing', True
        runner = h.runner()
        runner.run()
        self.assertEqual(h.applied(), [])
        self.assertEqual(len(h.pings()), 5)
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertTrue(any('part2-access' in x and '历史测试' in x for x in runner.record['missing']))

    def test_inspection_does_not_probe_pc_configure_clear_or_ping(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run(inspect_only=True)
        self.assertEqual(runner.record['status'], 'continuation_ready')
        self.assertFalse(any(x[0] in ('probe', 'collect', 'clear_pc', 'ping', 'checkpoint', 'export') for x in h.events))

    def test_explicit_recapture_keeps_earlier_stage_and_only_repeats_current(self):
        h = self.harness('part2')
        old = h.runner()
        old.run()
        history = {'source': str(old.folder/'run.json'), 'pings': copy.deepcopy(old.record['pings']),
                   'stages': {x['stage']: x for x in old.record['stages']}, 'rejected': []}
        h.events.clear()
        h.start_stage, h.configuration_present = 'part2-routing', True
        runner = h.runner(repeat_current=True)
        with patch.object(r, 'verified_history', return_value=history):
            runner.run()
        self.assertEqual(len(h.pings()), 5)
        self.assertTrue(all(x[1] == 'part2-routing' for x in h.pings()))
        self.assertEqual(h.applied(), [])
        self.assertEqual(len(runner.record['pings']), 6)

    def test_both_projects_run_after_ensp_style_unicode_resave(self):
        for part in ('part1', 'part2'):
            with self.subTest(part=part):
                h = self.harness(part)
                path = h.bundle/TOPOLOGY_FILES[part]
                manifest_path = h.bundle/'manifest.json'
                original_manifest = manifest_path.read_bytes()
                original_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                tree = read_topology(path)
                for dev in tree.findall('./devices/dev'):
                    if dev.get('model') == 'PC':
                        dev.set('settings', dev.get('settings')+' '+' '.join('-'+k+' '+v for k,v in SAVED_PC_DEFAULTS.items()))
                    dev.attrib.update({'cx': '123.000000', 'edit_left': '150'})
                devices = tree.find('devices')
                devices[:] = list(reversed(list(devices)))
                data = '<?xml version="1.0" encoding="UNICODE"?>\n'+ET.tostring(tree, encoding='unicode')
                path.write_bytes(data.encode('utf-16'))
                self.assertNotEqual(original_hash, hashlib.sha256(path.read_bytes()).hexdigest())
                runner = h.runner()
                runner.run()
                self.assertEqual(runner.record['status'], 'completed')
                self.assertEqual(len(h.pings()), 6)
                self.assertEqual(manifest_path.read_bytes(), original_manifest)

    def test_second_project_rejects_changed_critical_details_before_configuration(self):
        h = self.harness('part2')
        path = h.bundle/TOPOLOGY_FILES['part2']
        original = path.read_bytes()
        for change in ('gateway', 'mask', 'mac', 'id', 'console', 'link', 'active_multicast'):
            with self.subTest(change=change):
                path.write_bytes(original)
                tree = read_topology(path)
                nodes = {d.get('name'):d for d in tree.findall('./devices/dev')}
                if change in ('gateway', 'mask', 'mac'):
                    values = {'gateway': ('192.168.100.254', '192.168.100.253'),
                              'mask': ('255.255.255.0', '255.255.0.0'),
                              'mac': ('02-00-00-03-02-01', '02-00-00-03-02-99')}
                    before, after = values[change]
                    nodes['PC1'].set('settings', nodes['PC1'].get('settings').replace(before, after))
                elif change == 'id':
                    nodes['S1'].set('id', 'WRONG-BATCH-ID')
                elif change == 'console':
                    nodes['S1'].set('com_port', '2209')
                elif change == 'link':
                    tree.find('./lines/line/interfacePair').set('srcIndex', '4')
                else:
                    nodes['PC1'].set('settings', nodes['PC1'].get('settings')+' -simpc_group_num 1')
                path.write_bytes(ET.tostring(tree, encoding='utf-8', xml_declaration=True))
                with self.assertRaises(ValueError):
                    h.runner()
                self.assertEqual(h.events, [])
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        decision = self.root/'local'/'state'/'decisions.json'
        decision.parent.mkdir(parents=True)
        decision.write_text(json.dumps({'port_range': {'status': 'confirmed', 'interface': 'Ethernet',
            'source': 'user', 'note': '用户已确认；此文件为测试夹具'}}), encoding='utf-8')
        self.bundle, _ = generate_bundle(self.root/'local'/'topology', run_id='runner-test-fixture', decisions_path=decision)
        patcher = patch.object(r, 'ROOT', self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def harness(self, part='part1'):
        return Harness(self.root, self.bundle, part)

    def test_part1_completes_six_pings_in_ppt_order_and_preserves_isolation(self):
        h = self.harness()
        runner = h.runner()
        folder = runner.run()
        record = json.loads((folder/'run.json').read_text(encoding='utf-8'))
        self.assertEqual(record['kind'], '测试夹具')
        self.assertEqual(record['status'], 'completed')
        self.assertEqual(h.applied(), ['part1-default', 'part1-vlan2'])
        self.assertEqual([(x[1], x[3], x[4]) for x in h.pings()],
                         [(stage, target, 4) for stage in ('part1-default', 'part1-vlan2')
                          for target in ('PC2', 'PC3', 'PC4')])
        self.assertEqual([x['actual']['received'] for x in record['pings']], [4, 4, 4, 4, 0, 0])
        self.assertTrue(all(x['matches_expected'] for x in record['pings']))
        self.assertTrue(all('after_ping' in x and 'analysis' in x for x in record['stages']))
        self.assertEqual([x[1] for x in h.events if x[0] == 'probe'], [('PC1', 'PC2', 'PC3', 'PC4')])
        self.assertFalse(any(x[0] == 'enroll' for x in h.events))
        self.assertTrue((folder/'实测记录.md').is_file())
        self.assertEqual(record['collection_checklist']['automatic_status'], 'complete')
        self.assertTrue((folder/'project-source'/TOPOLOGY_FILES['part1']).is_file())
        self.assertIn('ARP请求原帧号', (folder/'实测记录.md').read_text(encoding='utf-8'))

    def test_part1_missing_broadcast_stops_before_changing_vlan(self):
        h = self.harness()
        h.part1_gap = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.applied(), ['part1-default'])
        self.assertEqual(len(h.pings()), 1)
        self.assertEqual(runner.record['pings'][0]['broadcast_evidence']['status'], 'incomplete')
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_part1_resumed_ping_rechecks_broadcast_without_resending_valid_history(self):
        h = self.harness()
        previous = h.runner()
        previous.run()
        history = {'source': str(previous.folder/'run.json'),
                   'pings': copy.deepcopy(previous.record['pings'][:1]),
                   'stages': {s['stage']: s for s in previous.record['stages']}, 'rejected': []}
        h.events.clear()
        runner = h.runner()
        with patch.object(r, 'verified_history', return_value=history):
            runner.run()
        self.assertEqual(len(h.pings()), 5)
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete')
        self.assertEqual(runner.record['pings'][0]['broadcast_evidence']['status'], 'verified')

    def test_part1_reused_incomplete_broadcast_stops_before_any_new_configuration(self):
        h = self.harness()
        previous = h.runner()
        previous.run()
        row = copy.deepcopy(previous.record['pings'][0])
        row['capture']['capture_evidence']['S1-PC4']['analysis']['frames'] = []
        history = {'source': str(previous.folder/'run.json'), 'pings': [row],
                   'stages': {s['stage']: s for s in previous.record['stages']}, 'rejected': []}
        h.events.clear()
        runner = h.runner()
        with patch.object(r, 'verified_history', return_value=history):
            runner.run()
        self.assertEqual(h.pings(), [])
        self.assertEqual(h.applied(), [])
        self.assertEqual(runner.record['status'], 'needs_attention')

    def test_part1_corrupt_archived_capture_cannot_pass_collection_audit(self):
        h = self.harness()
        runner = h.runner()
        runner.run()
        item = next(iter(runner.record['pings'][0]['capture']['capture_evidence'].values()))
        Path(item['window_path']).write_bytes(b'CORRUPTED TEST FIXTURE')
        runner.audit_part1_collection()
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')

    def test_part1_missing_analysis_csv_stays_pending(self):
        h = self.harness()
        runner = h.runner()
        runner.run()
        for stage in runner.record['stages']:
            for entry in stage['analysis']:
                (Path(entry['result_directory'])/'字段.csv').unlink(missing_ok=True)
        runner.audit_part1_collection()
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'pending')
        self.assertEqual(runner.record['status'], 'evidence_pending')

    def test_part1_unverified_pc4_stops_before_configuring(self):
        h = self.harness()
        runner = h.runner()
        original = FakePC.probe
        def incomplete(pc, names, output_dir):
            result = original(pc, names, output_dir)
            result['hosts']['PC4']['verified_mask'] = False
            return result
        with patch.object(FakePC, 'probe', incomplete):
            runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.applied(), [])
        self.assertEqual(h.pings(), [])

    def test_missing_screenshot_does_not_hide_completed_automatic_collection(self):
        h = self.harness()
        h.screenshots = False
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertEqual(runner.record['collection_checklist']['automatic_status'], 'complete')

    def test_part2_completes_six_pings_and_three_switch_after_records(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'completed', runner.record['missing'])
        self.assertEqual(h.applied(), ['part2-access', 'part2-routing'])
        self.assertEqual([(x[1], x[2], x[3]) for x in h.pings()],
            [('part2-access', 'PC1', 'PC2'), ('part2-routing', 'PC1', 'PC3'),
             ('part2-routing', 'PC3', 'PC1'), ('part2-routing', 'PC1', 'PC2'),
             ('part2-routing', 'PC2', 'PC1'), ('part2-routing', 'PC1', 'PC4')])
        self.assertEqual(runner.record['pings'][0]['actual']['received'], 0)
        self.assertTrue(all(row['matches_expected'] for row in runner.record['pings']))
        self.assertEqual([x[1] for x in h.events if x[0] == 'probe'], [('PC1', 'PC2', 'PC3', 'PC4')])
        for row in runner.record['pings'][1:]:
            self.assertTrue(any(item['forwarding_observed'] for item in row['forwarding_evidence']))
        self.assertTrue(any(x == ('collect', 'part2-routing', False) for x in h.events))
        self.assertEqual(h.capture_kwargs['kind'], '测试夹具')
        self.assertTrue(all(x[3] == '测试夹具' for x in h.events if x[0] == 'analyze'))

    def test_every_ping_has_arp_clear_and_ready_capture_before_send(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        previous_ping = -1
        for index, event in enumerate(h.events):
            if event[0] != 'ping':
                continue
            preceding = h.events[previous_ping+1:index]
            self.assertIn(('clear_pc', event[1], event[2]), preceding)
            self.assertEqual(preceding[-1][0], 'checkpoint')
            if event[1] == 'part2-routing' and EXPERIMENTS['part2']['hosts'][event[2]]['vlan'] != EXPERIMENTS['part2']['hosts'][event[3]]['vlan']:
                self.assertTrue(any(x[0] == 'query' and x[2] == ('reset arp dynamic', 'display arp') for x in preceding))
            previous_ping = index

    def test_preflight_guard_exception_has_no_configuration_ping_or_capture(self):
        h = self.harness()
        h.guard_error = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.applied(), [])
        self.assertEqual(h.pings(), [])
        self.assertFalse(any(x[0] in ('discover', 'query') for x in h.events))
        self.assertIn('wrong project', (runner.folder/'diagnostic.txt').read_text(encoding='utf-8'))

    def test_missing_pc_or_capture_preflight_stops_before_configuration(self):
        for attribute in ('probe_status', 'discovery_status'):
            with self.subTest(attribute=attribute):
                h = self.harness()
                setattr(h, attribute, 'needs_attention')
                runner = h.runner()
                runner.run()
                self.assertEqual(runner.record['status'], 'needs_attention')
                self.assertEqual(h.applied(), [])
                self.assertEqual(h.pings(), [])

    def test_stage_capture_checkpoint_failure_sends_no_ping(self):
        h = self.harness()
        h.fail_checkpoint = '*'
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.pings(), [])
        self.assertEqual(h.applied(), ['part1-default'])
        self.assertTrue(any('checkpoint missing' in x for x in runner.record['missing']))

    def test_per_ping_checkpoint_failure_sends_no_ping(self):
        h = self.harness()
        h.fail_checkpoint = '01-PC1-PC2'
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.pings(), [])
        self.assertTrue(any(x[0] == 'clear_pc' for x in h.events))

    def test_unverified_pc_arp_clear_stops_before_ping(self):
        h = self.harness()
        h.arp_clear = False
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.pings(), [])

    def test_unknown_or_partial_statistics_stop_following_stages(self):
        cases = [{'unknown': True}, {'sent': None}, {'sent': 3},
                 {'received': None}, {'status': 'incomplete'}]
        for override in cases:
            with self.subTest(override=override):
                h = self.harness()
                h.ping_override = override
                runner = h.runner()
                runner.run()
                self.assertEqual(runner.record['status'], 'needs_attention')
                self.assertEqual(len(h.pings()), 1)
                self.assertEqual(h.applied(), ['part1-default'])
                self.assertFalse(runner.record['pings'][0]['matches_expected'])
                self.assertIn('capture', runner.record['pings'][0])

    def test_timeout_never_resends_and_records_manual_stop(self):
        h = self.harness()
        h.ping_override = {'status': 'timeout', 'received': None, 'manual_stop_required': True}
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(len(h.pings()), 1)
        self.assertTrue(any('Ctrl+C' in x for x in runner.record['manual_actions']))
        self.assertTrue((runner.folder/'diagnostic.txt').exists())

    def test_unsubmitted_ping_preserves_keyboard_reason_without_capture_export(self):
        h = self.harness()
        h.ping_override = {'status': 'failed', 'sent': None, 'received': None, 'unknown': True,
                           'enter_sent': False, 'error': '等待Shift/Ctrl/Alt释放超时'}
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertIn('未提交', runner.record['error'])
        self.assertIn('Shift/Ctrl/Alt', runner.record['error'])
        self.assertTrue(runner.record['pings'][0]['not_submitted'])
        self.assertFalse(any(event[0] == 'export' for event in h.events))
        self.assertEqual(len(h.pings()), 1)
        self.assertEqual(h.applied(), ['part1-default'])

    def test_timeout_manual_stop_survives_simultaneous_capture_rotation_error(self):
        h = self.harness()
        h.ping_override = {'status': 'timeout', 'received': None, 'manual_stop_required': True}
        h.export_error = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(len(h.pings()), 1)
        self.assertTrue(any('Ctrl+C' in x for x in runner.record['manual_actions']))
        self.assertIn('Ctrl+C', (runner.folder/'实测记录.md').read_text(encoding='utf-8'))

    def test_complete_partial_loss_keeps_actual_count_and_observation(self):
        # 完整统计的部分丢包与未知/截断输出分开处理，绝不把3/4改写为4/4。
        h = self.harness()
        runner = h.runner()
        runner.prepare()
        h.stage = 'part1-default'
        h.ping_override = {'received': 3}
        runner.ping('part1-default', 'PC1', 'PC2', True, 1)
        self.assertEqual(runner.record['pings'][0]['actual']['received'], 3)
        self.assertTrue(runner.record['pings'][0]['matches_expected'])
        self.assertTrue(any('接收3/4' in x for x in runner.record['observations']))
        self.assertEqual(len(h.pings()), 1)

    def test_unexpected_reachability_stops_at_the_isolation_stage(self):
        h = self.harness('part2')
        h.ping_override = {'received': 4}
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.applied(), ['part2-access'])
        self.assertEqual(len(h.pings()), 1)

    def test_missing_screenshots_keeps_evidence_pending_after_execution(self):
        h = self.harness()
        h.screenshots = False
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertEqual(len(h.pings()), 6)
        self.assertEqual(len([x for x in runner.record['missing'] if '现场截图' in x]), 6)

    def test_missing_routed_arp_protocols_keeps_completed_traffic_evidence_pending(self):
        h = self.harness('part2')
        h.analyzer_summary = protocol_summary()
        h.analyzer_summary['arp_groups'] = []
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'evidence_pending')
        self.assertEqual(len(h.pings()), 6)
        self.assertEqual(len(runner.record['stages']), 2)
        self.assertEqual(len([x for x in runner.record['missing'] if 'ARP请求/应答' in x]), 3)
        self.assertTrue(all(x['matches_expected'] for x in runner.record['pings']))

    def test_export_rotation_exception_preserves_ping_and_halts(self):
        h = self.harness()
        h.export_error = True
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(len(h.pings()), 1)
        self.assertEqual(len(runner.record['pings']), 1)
        self.assertEqual(h.applied(), ['part1-default'])
        saved = json.loads((runner.folder/'run.json').read_text(encoding='utf-8'))
        self.assertIn('rotation failure', saved['error'])
        self.assertEqual(saved['pings'][0]['actual']['sent'], 4)

    def test_reported_capture_missing_halts_and_preserves_diagnostics(self):
        h = self.harness()
        h.capture_missing = ['TEST FIXTURE incomplete capture window']
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertIn(h.capture_missing[0], runner.record['missing'])
        self.assertEqual(len(h.pings()), 1)
        self.assertTrue((runner.folder/'capture-export-failure.json').is_file())

    def test_incomplete_capture_status_without_gap_text_still_halts(self):
        h = self.harness()
        h.export_status = 'incomplete'
        runner = h.runner()
        runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(len(h.pings()), 1)
        self.assertTrue((runner.folder/'capture-export-failure.json').is_file())

    def test_access_stage_gateway_arp_only_is_accepted_by_real_capture_validator(self):
        # S1默认时跨网段失败通常停留在网关ARP，尚未形成ICMP请求。
        from capture_workflow import CaptureSession
        h = self.harness('part2')
        runner = h.runner()
        runner.run()
        expectations = next(value for label, value in h.export_expectations
                            if label == 'part2-access-01-PC1-PC2')
        session = object.__new__(CaptureSession)
        session.hosts = runner.hosts
        evidence = {'S2-PC1': {'analysis': {'frames': [{
            'protocol': 'ARP', 'arp_opcode': 1, 'source_ip': '192.168.100.1',
            'destination_ip': '192.168.100.254', 'source_frame': 1}], 'icmp_echo_pairs': []}}}
        results, gaps = session._check_expectations(evidence, expectations)
        self.assertEqual(gaps, [], gaps)
        self.assertEqual(results[0]['status'], 'gateway_arp_without_echo_reply')

    def test_link_or_stp_not_ready_blocks_all_pings(self):
        h = self.harness('part2')
        h.query_down = True
        runner = h.runner()
        ticks = iter(range(0, 10000, 100))
        with patch.object(r.time, 'monotonic', side_effect=lambda: next(ticks)):
            runner.run()
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertEqual(h.pings(), [])
        self.assertIn('尚未发起', runner.record['error'])
        self.assertTrue(list((runner.folder/'readiness').rglob('*.txt')))

    def test_check_only_never_enrolls_clears_configures_or_pings(self):
        h = self.harness('part2')
        runner = h.runner()
        runner.interactive = True
        runner.run(check_only=True)
        self.assertEqual(runner.record['status'], 'ready_check_only')
        self.assertFalse(any(x[0] in ('enroll', 'checkpoint', 'export', 'clear_pc', 'ping', 'collect') for x in h.events))
        self.assertTrue(all(x[2] == ('display stp',) for x in h.events if x[0] == 'query'))

    def test_check_only_missing_capture_never_enrolls(self):
        h = self.harness()
        h.discovery_status = 'needs_input'
        runner = h.runner()
        runner.interactive = True
        runner.run(check_only=True)
        self.assertEqual(runner.record['status'], 'needs_attention')
        self.assertFalse(any(x[0] in ('enroll', 'collect', 'ping', 'checkpoint') for x in h.events))


class EvidenceValidationTests(unittest.TestCase):
    def test_protocol_evidence_requires_both_echo_relations_and_all_three_arps(self):
        summary = protocol_summary()
        self.assertEqual(r.validate_protocol_evidence([summary]), [])
        summary['arp_groups'].pop()
        self.assertIn('跨网段S1查询PC2的ARP请求/应答', r.validate_protocol_evidence([summary]))
        summary['icmp_echo_groups'][1]['matched_pairs'] = 0
        self.assertIn('跨VLAN ICMP请求/应答', r.validate_protocol_evidence([summary]))

    def test_state_checks_each_used_port_and_routed_vlanif(self):
        physical = '\n'.join(f'Eth0/0/{p} up up 0% 0% 0 0' for p in (1, 2))
        stp = '\n'.join(f'0 Eth0/0/{p} DESI FORWARDING NONE' for p in (1, 2))
        responses = {'display interface brief': physical, 'display stp brief': stp,
            'display ip interface brief': 'Vlanif100 192.168.100.254/24 up up\nVlanif200 192.168.200.254/24 up up'}
        self.assertEqual(r.state_issues('part2', 'S1', responses, True), [])
        responses['display ip interface brief'] = responses['display ip interface brief'].replace('200.254/24 up up', '200.254/24 down down')
        self.assertTrue(any('Vlanif200' in x for x in r.state_issues('part2', 'S1', responses, True)))
        responses['display stp brief'] = stp.replace('Eth0/0/1 DESI FORWARDING', 'Eth0/0/1 DESI DISCARDING')
        self.assertTrue(any('Ethernet0/0/1 STP' in x for x in r.state_issues('part2', 'S1', responses)))


if __name__ == '__main__':
    unittest.main()
