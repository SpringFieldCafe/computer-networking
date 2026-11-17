"""第一部分四观察点测试夹具；合成包仅用于代码验证。"""
import copy
import ipaddress
import struct
import unittest

from capture_workflow import analyze_frames, parse_capture
from lab_spec import EXP1_HOSTS
from part1_evidence import check_port_vlan
from test_capture_workflow import pcap_header, record


def fixture_windows(hosts, stage, target):
    source, destination = hosts['PC1'], hosts[target]
    smac = bytes.fromhex(source['mac'].replace('-', '').replace(':', ''))
    dmac = bytes.fromhex(destination['mac'].replace('-', '').replace(':', ''))
    sip = ipaddress.IPv4Address(source['ip']).packed
    dip = ipaddress.IPv4Address(destination['ip']).packed
    request = b'\xff'*6+smac+b'\x08\x06'+struct.pack('!HHBBH', 1, 0x800, 6, 4, 1)+smac+sip+b'\0'*6+dip
    reply = smac+dmac+b'\x08\x06'+struct.pack('!HHBBH', 1, 0x800, 6, 4, 2)+dmac+dip+smac+sip
    echo = []
    for reverse in (False, True):
        a, b, am, bm = (dip, sip, dmac, smac) if reverse else (sip, dip, smac, dmac)
        icmp = struct.pack('!BBHHH', 0 if reverse else 8, 0, 0, 17, 1)+b'TEST FIXTURE'
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(icmp), 7, 0, 64, 1, 0, a, b)
        echo.append(bm+am+b'\x08\x00'+ip+icmp)
    domain = set(hosts) if stage == 'part1-default' else {'PC1', 'PC2'}
    result = {}
    for name in hosts:
        packets = [request] if name in domain else []
        if target in domain and name in ('PC1', target):
            packets += [reply]+echo
        raw = pcap_header()+b''.join(record(p) for p in packets)
        result['S1-'+name] = {'raw': raw, 'analysis': analyze_frames(parse_capture(raw).frames, hosts, '测试夹具')}
    return result


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.hosts = {name: {**host, 'mac': f'02:00:00:00:00:0{i}'}
                      for i, (name, host) in enumerate(EXP1_HOSTS.items(), 1)}

    def check(self, stage, target, windows=None):
        return check_port_vlan(stage, target, self.hosts,
            {'capture_evidence': windows if windows is not None else fixture_windows(self.hosts, stage, target)})

    def test_all_six_tests_have_correct_broadcast_and_endpoint_pairs(self):
        for stage in ('part1-default', 'part1-vlan2'):
            for target in ('PC2', 'PC3', 'PC4'):
                with self.subTest(stage=stage, target=target):
                    result = self.check(stage, target)
                    self.assertEqual(result['status'], 'verified', result['missing'])
                    self.assertEqual(len(result['links']), 4)

    def test_missing_broadcast_on_uninvolved_pc_is_a_gap(self):
        windows = fixture_windows(self.hosts, 'part1-default', 'PC2')
        windows['S1-PC4']['analysis']['frames'] = []
        self.assertTrue(any('S1-PC4' in s for s in self.check('part1-default', 'PC2', windows)['missing']))

    def test_vlan2_broadcast_leak_is_rejected(self):
        windows = fixture_windows(self.hosts, 'part1-vlan2', 'PC3')
        windows['S1-PC3']['analysis'] = copy.deepcopy(windows['S1-PC1']['analysis'])
        self.assertTrue(any('跨广播域' in s for s in self.check('part1-vlan2', 'PC3', windows)['missing']))

    def test_wrong_source_mac_does_not_count_as_our_broadcast(self):
        windows = fixture_windows(self.hosts, 'part1-default', 'PC2')
        windows['S1-PC1']['analysis']['frames'][0]['source_mac'] = '02:00:00:00:00:ff'
        self.assertTrue(any('PC1链路' in s for s in self.check('part1-default', 'PC2', windows)['missing']))

    def test_source_only_capture_cannot_complete_endpoint_evidence(self):
        windows = fixture_windows(self.hosts, 'part1-default', 'PC3')
        windows['S1-PC3']['analysis']['arp_pairs'] = []
        windows['S1-PC3']['analysis']['icmp_echo_pairs'] = []
        self.assertEqual(self.check('part1-default', 'PC3', windows)['status'], 'incomplete')

    def test_changed_ttl_at_destination_is_rejected(self):
        windows = fixture_windows(self.hosts, 'part1-default', 'PC3')
        for frame in windows['S1-PC3']['analysis']['frames']:
            if frame.get('icmp_type') == 8:
                frame['ip_ttl'] -= 1
        self.assertTrue(any('TTL' in s for s in self.check('part1-default', 'PC3', windows)['missing']))

    def test_missing_link_does_not_mean_zero_frames(self):
        windows = fixture_windows(self.hosts, 'part1-vlan2', 'PC4')
        del windows['S1-PC4']
        self.assertTrue(any('缺少单次测试捕获窗口' in s for s in self.check('part1-vlan2', 'PC4', windows)['missing']))


if __name__ == '__main__':
    unittest.main()
