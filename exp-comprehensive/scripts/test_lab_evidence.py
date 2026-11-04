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
