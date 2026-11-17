"""第二部分原始字节测试夹具；所有数据均为合成，不连接实验设备。"""
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest

from capture_workflow import analyze_frames, parse_capture, CaptureSession
from lab_spec import EXP2_HOSTS, EXP2_LINKS
from part2_evidence import check_routed_test, route_links
from test_capture_workflow import pcap_header, record


def mac(value):
    return bytes.fromhex(value.replace('-', '').replace(':', ''))


def frame(smac, dmac, protocol, body, vlan=None):
    return mac(dmac)+mac(smac)+(struct.pack('!HHH', 0x8100, vlan, protocol) if vlan is not None
                              else struct.pack('!H', protocol))+body


def arp_pair(sip, dip, smac, dmac, vlan=None):
    def body(reverse):
        a, b, am, bm = (dip, sip, dmac, smac) if reverse else (sip, dip, smac, '00:00:00:00:00:00')
        return (struct.pack('!HHBBH', 1, 0x800, 6, 4, 2 if reverse else 1)+mac(am)
                +ipaddress.IPv4Address(a).packed+mac(bm)+ipaddress.IPv4Address(b).packed)
    return [frame(smac, 'ff:ff:ff:ff:ff:ff', 0x806, body(False), vlan),
            frame(dmac, smac, 0x806, body(True), vlan)]


def echo(sip, dip, smac, dmac, ttl, vlan=None, reverse=False, seq=1):
    icmp = struct.pack('!BBHHH', 0 if reverse else 8, 0, 0, 71, seq)+b'PART2 TEST FIXTURE'
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(icmp), 7, 0, ttl, 1, 0,
                     ipaddress.IPv4Address(sip).packed, ipaddress.IPv4Address(dip).packed)
    return frame(smac, dmac, 0x800, ip+icmp, vlan)


def fixture_windows(hosts, stage, source, target):
    a, b = hosts[source], hosts[target]
    aa, ab = f'{a["switch"]}-{source}', f'{b["switch"]}-{target}'
    ua, ub = f'S1-{a["switch"]}', f'S1-{b["switch"]}'
    packets = {f'{x}-{y}': [] for x, _, y, _ in EXP2_LINKS}
    gateways = {100: '02:00:00:00:01:fe', 200: '02:00:00:00:02:fe'}
    cross = a['vlan'] != b['vlan']
    if stage == 'part2-access':
        for link, vlan in ((aa, None), (ua, a['vlan'])):
            packets[link] += arp_pair(a['ip'], a['gateway'], a['mac'], gateways[a['vlan']], vlan)[:1]
    elif cross:
        for link, vlan in ((aa, None), (ua, a['vlan'])):
            packets[link] += arp_pair(a['ip'], a['gateway'], a['mac'], gateways[a['vlan']], vlan)
        for link, vlan in ((ab, None), (ub, b['vlan'])):
            packets[link] += arp_pair(b['gateway'], b['ip'], gateways[b['vlan']], b['mac'], vlan)
    else:
        for link in route_links(hosts, source, target):
            packets[link] += arp_pair(a['ip'], b['ip'], a['mac'], b['mac'], a['vlan'] if link.startswith('S1-') else None)
    if stage == 'part2-routing':
        for seq in range(1, 5):
            for reverse in (False, True):
                x, y = (b, a) if reverse else (a, b)
                ax, ay, ux, uy = (ab, aa, ub, ua) if reverse else (aa, ab, ua, ub)
                before_mac = gateways[x['vlan']] if cross else y['mac']
                after_mac = gateways[y['vlan']] if cross else x['mac']
                observations = [(ax, None, x['mac'], before_mac, 64),
                                (ay, None, after_mac, y['mac'], 63 if cross else 64)]
                if cross:
                    observations += [(ux, x['vlan'], x['mac'], before_mac, 64),
                                     (uy, y['vlan'], after_mac, y['mac'], 63)]
                else:
                    observations += [(link, x['vlan'], x['mac'], y['mac'], 64)
                                     for link in route_links(hosts, source, target) if link.startswith('S1-')]
                for link, vlan, smac, dmac, ttl in observations:
                    packets[link].append(echo(x['ip'], y['ip'], smac, dmac, ttl, vlan, reverse, seq))
    result = {}
    for link, data in packets.items():
        raw = pcap_header()+b''.join(record(packet) for packet in data)
        result[link] = {'link': link, 'raw': raw, 'analysis': analyze_frames(parse_capture(raw).frames, hosts, '测试夹具')}
    return result


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.hosts = {name: {**host, 'mac': f'02:00:00:03:02:{i:02x}'} for i, (name, host) in enumerate(EXP2_HOSTS.items(), 1)}

    def check(self, source='PC1', target='PC3', stage='part2-routing', windows=None):
        windows = windows if windows is not None else fixture_windows(self.hosts, stage, source, target)
        return check_routed_test(stage, source, target, self.hosts, {'capture_evidence': windows})

    def test_all_six_test_paths_verify_from_original_bytes(self):
        for stage, pairs in [('part2-access', [('PC1', 'PC2')]), ('part2-routing',
                [('PC1', 'PC3'), ('PC3', 'PC1'), ('PC1', 'PC2'), ('PC2', 'PC1'), ('PC1', 'PC4')])]:
            for source, target in pairs:
                with self.subTest(stage=stage, source=source, target=target):
                    result = self.check(source, target, stage)
                    self.assertEqual(result['status'], 'verified', result['missing'])

    def test_source_only_pairs_do_not_complete_required_path(self):
        windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC3')
        for link in ('S1-S3', 'S3-PC3'):
            windows[link]['analysis'] = {'frames': [], 'icmp_echo_pairs': []}
        validator = object.__new__(CaptureSession)
        validator.hosts = self.hosts
        self.assertFalse(validator._check_expectations(windows, [{'source': 'PC1', 'target': 'PC3', 'reachable': True}])[1])
        result = self.check(windows=windows)
        self.assertEqual(result['status'], 'incomplete')
        self.assertTrue(any('S3-PC3' in s for s in result['missing']))

    def test_empty_uninvolved_links_are_accepted(self):
        windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC2')
        self.assertEqual(windows['S3-PC4']['analysis']['total_frames'], 0)
        self.assertEqual(self.check(target='PC2', windows=windows)['status'], 'verified')

    def test_same_access_switch_requires_two_vlan_copies_on_same_trunk(self):
        windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC2')
        windows['S1-S2']['analysis']['frames'] = [r for r in windows['S1-S2']['analysis']['frames']
            if not r.get('vlan_tags') or r['vlan_tags'][0]['vlan'] == 100]
        self.assertEqual(self.check(target='PC2', windows=windows)['status'], 'incomplete')

    def test_mismatched_payload_at_target_is_rejected(self):
        windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC3')
        for row in windows['S3-PC3']['analysis']['frames']:
            if row.get('protocol') == 'ICMP':
                row['icmp_payload_hex'] = '00'
        self.assertEqual(self.check(windows=windows)['status'], 'incomplete')

    def test_missing_gateway_arp_and_bad_ttl_are_rejected(self):
        for problem in ('arp', 'ttl', 'tag', 'host_mac'):
            with self.subTest(problem=problem):
                windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC4')
                if problem == 'arp':
                    windows['S3-PC4']['analysis']['frames'] = [r for r in windows['S3-PC4']['analysis']['frames'] if r.get('protocol') != 'ARP']
                else:
                    for row in windows['S3-PC4' if problem != 'tag' else 'S1-S3']['analysis']['frames']:
                        if row.get('icmp_type') == 8:
                            row.update({'ttl': {'ip_ttl': 64}, 'tag': {'vlan_tags': [{'vlan': 100}]},
                                        'host_mac': {'destination_mac': '02:00:00:00:00:ff'}}[problem])
                self.assertEqual(self.check(target='PC4', windows=windows)['status'], 'incomplete')

    def test_invalid_reverse_ttl_or_wrong_source_arp_mac_is_rejected(self):
        for problem in ('reply_ttl', 'arp_mac'):
            with self.subTest(problem=problem):
                windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', 'PC4')
                for row in windows['S2-PC1']['analysis']['frames']:
                    if problem == 'reply_ttl' and row.get('icmp_type') == 0:
                        row['ip_ttl'] = 64
                    elif problem == 'arp_mac' and row.get('arp_opcode') == 1:
                        row['source_mac'] = row['arp_source_mac'] = '02:00:00:00:00:ff'
                self.assertEqual(self.check(target='PC4', windows=windows)['status'], 'incomplete')

    def test_real_tshark_recognizes_required_protocols_from_routed_fixtures(self):
        import analyze_capture as analyzer
        from run_project import validate_protocol_evidence
        try:
            binary = analyzer.resolve_tshark()
        except analyzer.AnalysisError:
            self.skipTest('未安装TShark；原始字节路径测试仍运行')
        analyzer.ANALYSIS_ROOT.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='part2-fixture-', dir=analyzer.ANALYSIS_ROOT) as temporary:
            summaries = []
            for target, links in [('PC3', ['S2-PC1']), ('PC2', ['S2-PC1', 'S2-PC2'])]:
                windows = fixture_windows(self.hosts, 'part2-routing', 'PC1', target)
                for link in links:
                    path = Path(temporary)/(target+'-'+link+'.pcap')
                    path.write_bytes(windows[link]['raw'])
                    _, summary = analyzer.analyze(path, binary, scenario='inter-vlan', kind='测试夹具')
                    summaries.append(summary)
            self.assertEqual(validate_protocol_evidence(summaries), [])


if __name__ == '__main__':
    unittest.main()
