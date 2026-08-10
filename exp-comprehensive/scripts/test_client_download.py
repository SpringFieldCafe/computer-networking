"""用临时文件验证 Client2 的 HTTP 回显和下载接续。"""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import station_session as station


class ClientDownloadTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        self.project = root / "sample.topo"
        self.package = root / "records" / "sample"
        self.package.mkdir(parents=True)
        self.source = root / "www" / station.lab.HTTP_FILE
        self.download = root / "downloads" / station.lab.HTTP_FILE
        for path in (self.source, self.download):
            path.parent.mkdir()
            path.write_bytes(b"sample")
        self.digest = sha256(b"sample").hexdigest()
        self.response = {"url": station.http_url(), "http_200": True}
        self.record = self.package / "http-result.json"
        self.transcript = self.package / "client2-http-response.txt"
        self.transcript.write_text(station.http_url() + "\nHTTP/1.1 200 OK\n", encoding="utf-8")

    def test_legacy_verified_download_uses_archived_digest(self):
        record = dict(self.response, verified=True, sha256=self.digest)
        self.record.write_text(json.dumps(record), encoding="utf-8")
        confirmed = station.confirmed_http_response(self.package)
        self.assertEqual(station.compare_download(self.project, confirmed)["sha256"], self.digest)

        # 同一工程的源文件和下载文件都可能在下一轮被替换。
        original = self.record.read_bytes()
        for path in (self.source, self.download):
            path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            station.finish_download(self.project, self.package)
        self.assertEqual(self.record.read_bytes(), original)

    def test_each_available_digest_must_agree(self):
        for key in ("expected_sha256", "sha256"):
            with self.subTest(key=key):
                record = dict(self.response, expected_sha256=self.digest, sha256=self.digest)
                record[key] = sha256(b"other").hexdigest()
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    station.compare_download(self.project, record)

    def test_first_download_compares_both_files(self):
        result = station.compare_download(self.project, self.response)
        self.assertTrue(result["verified"])
        self.assertEqual(result["sha256"], self.digest)
        self.download.write_bytes(b"partial")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            station.compare_download(self.project, self.response)
