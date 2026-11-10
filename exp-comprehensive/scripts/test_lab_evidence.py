"""用临时批次核对综合实验的离线判定。"""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import comprehensive_lab as lab
import evidence


class LabEvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.project = Path(folder.name).resolve() / "sample.topo"
        self.package = self.project.parent / "records" / "sample"
        self.package.mkdir(parents=True)

    def write_json(self, name, value):
        (self.package / name).write_text(json.dumps(value), encoding="utf-8")

    def dns_pending(self, records):
        self.write_json("server-results.json", {
            "dns": {"ip": lab.DNS_IP, "port": 53, "records": records},
        })
        result = evidence.summarize(self.project, self.package)
        return any(item.startswith("DNS") for item in result["pending"])

    def test_same_host_cannot_point_to_two_servers(self):
        expected = [lab.DOMAIN, lab.ENDPOINTS["WWW"][0]]
        self.assertTrue(self.dns_pending([expected, [lab.DOMAIN, lab.DNS_IP]]))
        self.assertTrue(self.dns_pending([expected, [lab.DOMAIN.upper() + ".", lab.DNS_IP]]))

    def test_check_only_the_requested_host(self):
        expected = [lab.DOMAIN, lab.ENDPOINTS["WWW"][0]]
        other = ["other.example", lab.DNS_IP]
        self.assertFalse(self.dns_pending([expected, other, expected]))
        self.assertFalse(self.dns_pending([[lab.DOMAIN.upper() + ".", expected[1]]]))
        self.assertTrue(self.dns_pending([other]))

    def test_invalid_dns_rows_remain_pending(self):
        for records in (None, [[lab.DOMAIN]], [[lab.DOMAIN, []]]):
            with self.subTest(records=records):
                self.assertTrue(self.dns_pending(records))

    def ping_record(self, target, echo):
        address = lab.ENDPOINTS["WWW"][0] if target == lab.DOMAIN else target
        heading = f"{target} [{address}]" if target != address else target
        replies = "".join(f"From {address}: bytes=32 seq={i} ttl=64\r\n" for i in range(1, 5))
        raw = (f"{echo}\r\nPing {heading}: 32 data bytes\r\n{replies}"
               f"--- {address} ping statistics ---\r\n"
               "4 packet(s) transmitted\r\n4 packet(s) received\r\nPC>")
        before = "PC>"
        after = before + raw
        path = self.package / f"{target}.txt"
        path.write_bytes(f"=== BEFORE (原文) ===\n{before}\n=== AFTER (原文) ===\n{after}".encode())
        self.write_json(path.with_suffix(".json").name, {
            "status": "completed", "boundary_verified": True, "command": f"ping {target} -c 4 -w 1000",
            "before_text": before, "after_text": after, "raw_text": raw,
        })
        return {"target": target, "status": "completed", "raw_file": str(path)}

    def test_recheck_matches_command_in_console_delta(self):
        target = lab.PING_TARGETS[0]
        for echo in ("", f"ping {target} -c 2 -w 1000", f"ping {lab.PING_TARGETS[1]} -c 4 -w 1000"):
            with self.subTest(echo=echo):
                self.write_json("client1-results.json", [self.ping_record(target, echo)])
                self.assertNotIn(target, evidence.verified_pings(self.package))

    def test_valid_ip_and_domain_echoes(self):
        rows = [self.ping_record(target, f"ping {target} -c 4 -w 1000") for target in lab.PING_TARGETS]
        self.write_json("client1-results.json", rows)
        pings = evidence.verified_pings(self.package)
        self.assertEqual(set(pings), set(lab.PING_TARGETS))
        self.assertEqual(pings[lab.DOMAIN]["statistics_ip"], lab.ENDPOINTS["WWW"][0])

    def test_damaged_snapshot_does_not_discard_other_targets(self):
        first, second = lab.PING_TARGETS[:2]
        rows = [self.ping_record(target, f"ping {target} -c 4 -w 1000") for target in (first, second)]
        self.write_json("client1-results.json", rows)
        damaged = Path(rows[0]["raw_file"]).with_suffix(".json")
        damaged.write_bytes(b'{"status":')
        result = evidence.summarize(self.project, self.package)
        self.assertEqual(set(result["pings"]), {second})
        self.assertTrue(any(str(damaged) in item for item in result["pending"]))
        self.assertIn(f"Client1 ping {first}", result["pending"])
        self.assertNotIn(f"Client1 ping {second}", result["pending"])
        self.assertEqual(damaged.read_bytes(), b'{"status":')

    def test_invalid_record_shapes_remain_pending(self):
        for clients, servers in [(None, []), ([None, {"target": []}], {"www": None})]:
            with self.subTest(clients=clients):
                self.write_json("client1-results.json", clients)
                self.write_json("server-results.json", servers)
                result = evidence.summarize(self.project, self.package)
                self.assertFalse(result["pings"])
                self.assertTrue(any(item.startswith("WWW") for item in result["pending"]))

    def test_windows_bom_in_service_records(self):
        path = self.package / "server-results.json"
        www = {"ip": lab.ENDPOINTS["WWW"][0], "port": 80, "file": lab.HTTP_FILE}
        path.write_text(json.dumps({"www": www}), encoding="utf-8-sig")
        result = evidence.summarize(self.project, self.package)
        self.assertFalse(any(item.startswith("WWW") for item in result["pending"]))
        self.assertTrue(any(item.startswith("DNS") for item in result["pending"]))
