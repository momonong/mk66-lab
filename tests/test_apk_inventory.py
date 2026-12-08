"""用自行建立的 ZIP 驗證比對範圍與完整性，不使用原廠素材。"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import BadZipFile, ZIP_STORED, ZipFile

from scripts.apk_inventory import inspect_group, inventory, scan_members


class ApkInventoryTests(unittest.TestCase):
    def test_names_and_content_are_independent_and_parallel_order_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            with ZipFile(path, "w") as archive:
                archive.writestr("res/raw/rh266fp.bin", b"other board")
                archive.writestr("classes.dex", b"x" * (128 * 1024 - 2) + b"rb281eag-fixture")
                archive.writestr("resources.arsc", "rtl8763ew".encode("utf-16le"))
            report = inventory(path, 1)
            self.assertEqual(report, inventory(path, 3))
            self.assertEqual(report["掃描檔案數"], 3)
            self.assertEqual(report["線索"]["RH266FP"]["路徑"], ["res/raw/rh266fp.bin"])
            self.assertEqual(report["線索"]["RH266FP"]["內容"], [])
            self.assertEqual(report["線索"]["RB281EAG"]["內容"], ["classes.dex"])
            self.assertEqual(report["線索"]["RTL8763EW"]["內容"], ["resources.arsc"])
            self.assertEqual(report["線索"]["RTL8762D"]["內容"], [])
            self.assertEqual(report["bin成員"][0]["位元組"], 11)

    def test_damaged_member_cannot_be_reported_as_no_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.apk"
            with ZipFile(path, "w", compression=ZIP_STORED) as archive:
                archive.writestr("classes.dex", b"original-value")
            path.write_bytes(path.read_bytes().replace(b"original-value", b"modified-value", 1))
            with self.assertRaises(BadZipFile):
                inventory(path, 2)

    def test_replacement_during_scan_cannot_mix_hash_and_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            replacement = Path(tmp) / "later.apk"
            for file, content in [(path, b"RB281EAG"), (replacement, b"RH266FP")]:
                with ZipFile(file, "w") as archive:
                    archive.writestr("classes.dex", content)

            def replace_then_scan(path_arg, before, archive, workers):
                replacement.replace(path)
                return scan_members(path_arg, before, archive, workers)

            with patch("scripts.apk_inventory.scan_members", side_effect=replace_then_scan):
                with self.assertRaisesRegex(ValueError, "掃描期間變動"):
                    inventory(path, 2)

    def test_parallel_groups_use_independent_zip_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.apk"
            with ZipFile(path, "w") as archive:
                for i in range(8):
                    archive.writestr(f"res/{i}.data", b"RB281EAG" * 1024)
            readers = []

            def record_reader(archive, names):
                readers.append(archive)
                return inspect_group(archive, names)

            with patch("scripts.apk_inventory.inspect_group", side_effect=record_reader):
                report = inventory(path, 4)
            self.assertEqual(len(set(readers)), 4)
            self.assertEqual(len(report["線索"]["RB281EAG"]["內容"]), 8)
