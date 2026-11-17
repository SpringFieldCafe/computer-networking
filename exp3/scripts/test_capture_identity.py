"""链路自动识别测试；仅在临时夹具文件追加合成BPDU。"""
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import capture_workflow as c
from capture_identity import bridge_mac, identify_link
from test_capture_workflow import pcap_header, record


def bpdu(bridge='020000000001', port=1, root='020000000099'):
    address = bytes.fromhex(bridge)
    body = (b'\x42\x42\x03'+struct.pack('!HBBB', 0, 3, 2, 0)
            +struct.pack('!H', 32768)+bytes.fromhex(root)+struct.pack('!I', 0)
            +struct.pack('!H', 32768)+address+struct.pack('!H', 0x8000+port)
            +struct.pack('!HHHHB', 0, 20*256, 2*256, 15*256, 0))
    return bytes.fromhex('0180c2000000')+address+struct.pack('!H', len(body))+body


class IdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='identity-fixture-', dir=c.ROOT/'exp3'/'local')
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.metadata = {'S1-PC1': {'endpoints': [{'bridge_mac': '0200-0000-0001', 'port': 1}]},
                         'S1-PC2': {'endpoints': [{'bridge_mac': '0200-0000-0001', 'port': 2}]}}
        self.candidates = []

    def candidate(self, name, pid, port=1, bridge='020000000001', **extra):
        path = self.folder/name
        path.write_bytes(pcap_header()+record(bpdu(bridge, port)))
        candidate = {'path': str(path), 'pid': pid, 'started_at': f'2026-01-01T00:00:{pid%60:02d}+00:00',
                     'capture_helper_pid': 123, 'controller_pid': 456, **extra}
        self.candidates.append(candidate)
        return candidate

    def append(self, candidate, port=1):
        with Path(candidate['path']).open('ab') as stream:
            stream.write(record(bpdu(port=port)))

    def session(self, links=('S1-PC1',), mapping=None):
        return c.CaptureSession(links, {}, self.folder/'output', candidates=lambda: list(self.candidates),
            mapping=mapping, link_metadata=self.metadata, automatic_identity=True, require_active=True,
            controller_pid=456, retry_seconds=0, activity_wait=.01, kind='测试夹具')

    def test_own_bridge_and_port_are_used_instead_of_root_bridge(self):
        text = 'CIST Bridge :32768.0200-0000-0001\nCIST Root/ERPC :32768.0200-0000-0099 / 0'
        self.assertEqual(bridge_mac(text), '020000000001')
        frames = c.parse_capture(pcap_header()+record(bpdu())).frames
        self.assertEqual(identify_link(frames, self.metadata), 'S1-PC1')
        self.assertIsNone(identify_link(c.parse_capture(pcap_header()+record(bpdu(port=3))).frames, self.metadata))

    def test_stale_live_pid_is_replaced_by_correct_growing_capture(self):
        old = self.candidate('old.pcap', 10)
        new = self.candidate('new.pcap', 20)
        session = self.session(mapping={'S1-PC1': {**old, 'link': 'S1-PC1'}})
        with patch.object(c.time, 'sleep', side_effect=lambda _: self.append(new)):
            result = session.discover()
        self.assertEqual(result['status'], 'ready')
        selected = result['captures'][0]
        self.assertEqual(selected['pid'], 20)
        self.assertEqual(selected['previous_captures'][0]['pid'], 10)
        self.assertFalse((self.folder/'output').exists())

    def test_two_active_files_on_same_link_keep_valid_current_binding(self):
        old = self.candidate('old.pcap', 10)
        new = self.candidate('new.pcap', 20)
        session = self.session(mapping={'S1-PC1': old})
        def grow(_):
            self.append(old)
            self.append(new)
        with patch.object(c.time, 'sleep', side_effect=grow):
            self.assertEqual(session.discover()['captures'][0]['pid'], 10)

    def test_all_links_are_identified_without_window_number_input(self):
        one = self.candidate('one.pcap', 10, port=1)
        two = self.candidate('two.pcap', 20, port=2)
        session = self.session(links=tuple(self.metadata))
        def grow(_):
            self.append(one, 1)
            self.append(two, 2)
        with patch.object(c.time, 'sleep', side_effect=grow):
            result = session.enroll_missing(input_fn=lambda _: self.fail('不应询问编号'))
        self.assertEqual(result['status'], 'ready')
        self.assertEqual({x['link']: x['pid'] for x in result['captures']}, {'S1-PC1': 10, 'S1-PC2': 20})

    def test_static_capture_is_not_accepted_even_with_live_pid_and_old_mapping(self):
        old = self.candidate('old.pcap', 10)
        session = self.session(mapping={'S1-PC1': {**old, 'enrollment_path': 'old.json'}})
        with patch.object(c.time, 'sleep', return_value=None):
            result = session.discover()
        self.assertTrue(result['needs_input'])
        self.assertEqual(result['missing'], ['S1-PC1'])

    def test_other_apps_and_other_project_captures_are_not_opened(self):
        self.candidate('other-app.pcap', 10, capture_helper_pid=None)
        self.candidate('other-project.pcap', 20, controller_pid=999)
        session = self.session()
        with patch.object(session, '_snapshot', side_effect=AssertionError('不应读取无关原包')):
            self.assertTrue(session.discover()['needs_input'])

    def test_capture_exit_during_activity_wait_prevents_binding(self):
        candidate = self.candidate('gone.pcap', 10)
        def disappear(_):
            self.append(candidate)
            self.candidates.clear()
        with patch.object(c.time, 'sleep', side_effect=disappear):
            self.assertTrue(self.session().discover()['needs_input'])

    def test_same_file_body_replacement_is_not_append_activity(self):
        candidate = self.candidate('reused.pcap', 10)
        def replace(_):
            Path(candidate['path']).write_bytes(pcap_header()+record(bpdu(root='020000000077'))+record(bpdu()))
        with patch.object(c.time, 'sleep', side_effect=replace):
            self.assertTrue(self.session().discover()['needs_input'])

    def test_two_physical_links_in_one_file_are_ambiguous(self):
        candidate = self.candidate('mixed.pcap', 10)
        self.append(candidate, 2)
        self.assertTrue(self.session().discover()['needs_input'])

    def test_stale_raw_is_archived_before_named_link_restart_prompt(self):
        old = self.candidate('old.pcap', 10)
        session = self.session(mapping={'S1-PC1': old})
        new = []
        def progress(message):
            if '停止抓包后' in message:
                self.assertTrue(list((self.folder/'output'/'raw').glob('*.pcap')))
                new.append(self.candidate('new.pcap', 20, started_at=c.now()))
        def grow(_):
            if new:
                self.append(new[0])
        with patch.object(c.time, 'sleep', side_effect=grow):
            result = session.enroll_missing(progress=progress, timeout=1, settle_seconds=0)
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['captures'][0]['pid'], 20)
        self.assertTrue(Path(old['path']).is_file())

    def test_unrelated_new_window_during_prompt_is_ignored_without_reading_it(self):
        session = self.session()
        foreign, correct = [], []
        def progress(message):
            if '右键链路' in message:
                foreign.append(self.candidate('foreign.pcap', 10, controller_pid=999, started_at=c.now()))
        def grow(_):
            if foreign and not correct:
                correct.append(self.candidate('correct.pcap', 20, started_at=c.now()))
            elif correct:
                self.append(correct[0])
        snapshot = session._snapshot
        def only_our_capture(source, **kwargs):
            self.assertNotEqual(source.get('controller_pid'), 999)
            return snapshot(source, **kwargs)
        with patch.object(c.time, 'sleep', side_effect=grow), patch.object(session, '_snapshot', side_effect=only_our_capture):
            result = session.enroll_missing(progress=progress, timeout=1, settle_seconds=0)
        self.assertEqual(result['status'], 'ready')
        self.assertEqual(result['captures'][0]['pid'], 20)


if __name__ == '__main__':
    unittest.main()
