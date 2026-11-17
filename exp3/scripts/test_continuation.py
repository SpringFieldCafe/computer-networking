"""接续测试全部使用临时文件和协议夹具；不连接真实设备。"""
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest

import continuation as c
from lab_spec import EXPERIMENTS
from test_pc_console import ipconfig_text
from test_capture_workflow import pcap_header, record


class ConfigurationTests(unittest.TestCase):
    def query(self, port, commands, output):
        name = {2200: 'S1', 2201: 'S2', 2202: 'S3', 2100: 'S1'}[port]
        stage = self.stages[name]
        rows = {p: ('hybrid', 1, '-') for p in range(1, 23)}
        vlans, addresses = [1], ['Vlanif1 unassigned up down']
        if stage == 'vlan2':
            vlans.append(2)
            rows.update({p: ('access', 2, '-') for p in range(13, 23)})
        elif stage == 'access':
            vlans += [100, 200]
            rows.update({1: ('access', 100, '-'), 2: ('access', 200, '-'), 3: ('trunk', 1, '1 100 200')})
        elif stage in ('trunk', 'routing', 'bad_gateway'):
            vlans += [100, 200]
            rows.update({p: ('trunk', 1, '1 100 200') for p in (1, 2)})
            if stage != 'trunk':
                addresses += [f'Vlanif{v} 192.168.{v}.254/24 up up' for v in (100, 200)]
            if stage == 'bad_gateway':
                addresses[-1] = 'Vlanif200 192.168.200.253/24 up up'
        text = '\n'.join(f'Ethernet0/0/{p} {mode} {vid} {allowed}' for p, (mode, vid, allowed) in rows.items())
        text = text.replace('Ethernet0/0/12 ', ' ---- More ----    Ethernet0/0/12 ')
        return {'display port vlan': text, 'display vlan': '\n'.join(f'{v} common' for v in vlans),
                'display ip interface brief': '\n'.join(addresses)}

    def inspect(self, part='part2'):
        return c.inspect_configuration(part, self.query, Path('unused-test-output'))

    def test_identifies_initial_access_l2_and_routed_states(self):
        self.stages = dict.fromkeys(('S1', 'S2', 'S3'), 'default')
        self.assertEqual(self.inspect()['stage'], 'part2-access')
        self.assertFalse(self.inspect()['configuration_present'])
        self.stages.update(S2='access', S3='access')
        self.assertTrue(self.inspect()['configuration_present'])
        self.stages['S1'] = 'trunk'
        self.assertEqual(self.inspect()['stage'], 'part2-routing')
        self.assertFalse(self.inspect()['configuration_present'])
        self.stages['S1'] = 'routing'
        self.assertTrue(self.inspect()['configuration_present'])

    def test_wrong_gateway_is_rejected(self):
        self.stages = dict(S1='bad_gateway', S2='access', S3='access')
        with self.assertRaisesRegex(ValueError, 'Vlanif'):
            self.inspect()

    def test_both_part1_states_are_recognized_with_pager(self):
        self.stages = dict(S1='default')
        self.assertEqual(self.inspect('part1')['stage'], 'part1-default')
        self.stages['S1'] = 'vlan2'
        self.assertEqual(self.inspect('part1')['stage'], 'part1-vlan2')

    def test_incomplete_tables_are_not_assumed_default(self):
        with self.assertRaisesRegex(ValueError, '不完整'):
            c.inspect_configuration('part2', lambda *args: dict.fromkeys(args[1], '<S1>'), Path('unused'))


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.local = self.root/'local'
        self.old = self.local/'runs'/'20260101-part2'
        self.old.mkdir(parents=True)
        self.bundle = self.local/'topology'/'fixture'
        self.hosts = {
            name: {**host, 'mac': f'02-00-00-03-02-{i:02X}'}
            for i, (name, host) in enumerate(EXPERIMENTS['part2']['hosts'].items(), 1)}
        self.guard = {'console_owners': [{'Port': 2200+i, 'PID': 321, 'Name': 'eNSP_Client'} for i in range(3)],
                      'device_ids': dict(S1='fixture1', S2='fixture2', S3='fixture3')}
        links = [f'{a}-{b}' for a, _, b, _ in EXPERIMENTS['part2']['links']]
        self.bindings = [{'link': link, 'path': str(self.local/'active'/link), 'pid': 1000+i,
                          'started_at': '2026-01-01T00:00:00Z'} for i, link in enumerate(links)]
        config = self.old/'console'
        config.mkdir()
        manifest = {'stage': 'part2-access', 'status': 'configuration_verified', 'files': {}, 'devices': {}}
        for name in ('S1', 'S2', 'S3'):
            log = config/(name+'.txt')
            log.write_bytes(b'TEST FIXTURE CONFIGURATION')
            manifest['files'][log.name] = hashlib.sha256(log.read_bytes()).hexdigest()
            manifest['devices'][name] = {'configuration_ok': True}
        (config/'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        identity = self.command('identity', 'ipconfig', ipconfig_text(self.hosts['PC1']))
        body = ('Ping 192.168.200.2: 32 data bytes, Press Ctrl_C to break\r\n'
                + 'From 192.168.100.1: Destination host unreachable\r\n'*4
                + '\r\n--- 192.168.100.254 ping statistics ---\r\n'
                '  4 packet(s) transmitted\r\n  0 packet(s) received\r\n  100.00% packet loss\r\nPC>')
        actual = self.command('ping', 'ping 192.168.200.2 -c 4 -w 1000', body,
                              status='unrecognized_output', identity_record=identity['raw_file'])
        packet = (b'\xff'*6+bytes.fromhex('020000030201')+b'\x08\x06'
                  +struct.pack('!HHBBH', 1, 0x800, 6, 4, 1)+bytes.fromhex('020000030201')
                  +ipaddress.IPv4Address('192.168.100.1').packed+b'\0'*6
                  +ipaddress.IPv4Address('192.168.100.254').packed)
        items = {}
        for binding in self.bindings:
            link = binding['link']
            tagged = packet[:12]+struct.pack('!HH', 0x8100, 100)+packet[12:]
            data = pcap_header()+(record(packet) if link == 'S2-PC1' else record(tagged) if link == 'S1-S2' else b'')
            path = self.old/(link+'.pcap')
            path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            items[link] = {'source': {'path': binding['path'], 'capture_pid': binding['pid'],
                                     'raw_copy': str(path), 'sha256': digest},
                           'window_path': str(path), 'window_sha256': digest,
                           'start_offset': 24, 'end_offset': len(data)}
        self.data = {'part': 'part2', 'kind': '测试夹具', 'operation': 'project_run', 'bundle': str(self.bundle),
                     'runtime_guard': self.guard, 'capture_discovery': {'captures': self.bindings},
                     'stages': [{'stage': 'part2-access', 'configuration': str(config)}],
                     'pings': [{'stage': 'part2-access', 'source': 'PC1', 'target': 'PC2', 'expected': False,
                                'actual': actual, 'capture': {'status': 'complete', 'missing': [], 'capture_evidence': items}}]}
        self.save()

    def command(self, label, command, body, **extra):
        path = self.old/(label+'.txt')
        before, raw = 'PC>', command+'\r\n'+body
        actual = {'raw_file': str(path), 'command': command, 'source': 'PC1', 'process_id': 321,
                  'before_text': before, 'after_text': before+raw, 'raw_text': raw,
                  'boundary_verified': True, 'enter_sent': True, 'manual_stop_required': False,
                  'status': 'completed', **extra}
        path.write_bytes(('=== BEFORE (原文) ===\n'+before+'\n=== AFTER (原文) ===\n'+before+raw).encode())
        path.with_suffix('.json').write_text(json.dumps(actual), encoding='utf-8')
        return actual

    def save(self):
        (self.old/'run.json').write_text(json.dumps(self.data), encoding='utf-8')

    def verify(self, **kwargs):
        return c.verified_history(self.root, 'part2', self.bundle, self.hosts, '测试夹具', self.guard,
            kwargs.get('bindings', self.bindings), [('part2-access', 'PC1', 'PC2', False)], self.local/'runs'/'current')

    def test_reparses_failure_and_rechecks_packets_without_changing_old_files(self):
        before = {p: p.read_bytes() for p in self.old.iterdir() if p.is_file()}
        result = self.verify()
        self.assertEqual(len(result['pings']), 1, result['rejected'])
        actual = result['pings'][0]['actual']
        self.assertEqual(actual['status'], 'completed')
        self.assertTrue(actual['gateway_statistics'])
        self.assertEqual(actual['previous_parse_status'], 'unrecognized_output')
        self.assertEqual(actual['received'], 0)
        self.assertTrue(all(p.read_bytes() == data for p, data in before.items()))

    def test_changed_window_or_missing_configuration_prevents_reuse(self):
        path = self.old/'S2-PC1.pcap'
        path.write_bytes(path.read_bytes()+b'changed')
        self.assertEqual(self.verify()['pings'], [])
        (self.old/'console'/'S1.txt').unlink()
        self.assertEqual(self.verify()['pings'], [])

    def test_recycled_pid_or_different_owner_prevents_reuse(self):
        bindings = copy.deepcopy(self.bindings)
        bindings[0]['started_at'] = '2026-01-02T00:00:00Z'
        self.assertEqual(self.verify(bindings=bindings)['pings'], [])
        self.data['runtime_guard'] = copy.deepcopy(self.guard)
        self.data['runtime_guard']['console_owners'][0]['PID'] = 999
        self.save()
        self.assertEqual(self.verify()['pings'], [])

    def test_automatic_rebind_trace_preserves_valid_original_test(self):
        bindings = copy.deepcopy(self.bindings)
        for binding, original in zip(bindings, self.bindings):
            binding.update(path=binding['path']+'-new', pid=binding['pid']+100,
                           started_at='2026-01-02T00:00:00Z', previous_captures=[copy.deepcopy(original)])
        result = self.verify(bindings=bindings)
        self.assertEqual(len(result['pings']), 1, result['rejected'])

    def test_gateway_arp_only_at_source_cannot_reuse_incomplete_uplink_evidence(self):
        item = self.data['pings'][0]['capture']['capture_evidence']['S1-S2']
        path = Path(item['window_path'])
        path.write_bytes(pcap_header())
        item['source']['sha256'] = item['window_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        item['end_offset'] = len(path.read_bytes())
        self.save()
        result = self.verify()
        self.assertEqual(result['pings'], [])
        self.assertTrue(any('必要观察点' in x['reason'] for x in result['rejected']))

    def test_command_boundary_or_unknown_counts_prevents_reuse(self):
        self.data['pings'][0]['actual']['raw_text'] += 'concurrent input'
        self.save()
        self.assertEqual(self.verify()['pings'], [])

    def test_reused_record_can_be_verified_again(self):
        result = self.verify()
        self.data['pings'] = result['pings']
        newer = self.local/'runs'/'20260102-part2'
        newer.mkdir()
        (newer/'run.json').write_text(json.dumps(self.data), encoding='utf-8')
        self.assertEqual(len(self.verify()['pings']), 1)
        self.assertIn('20260102', self.verify()['source'])


if __name__ == '__main__':
    unittest.main()
