"""用合成錶面檢查長時間離線比對的案例數、索引分割與輸入指紋。"""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_watchface_roundtrip import sample


ROOT = Path(__file__).resolve().parents[1]


class SweepTests(unittest.TestCase):
    def test_independent_partitions_account_for_each_resource_byte(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            blob = sample()
            (d / "sample.bin").write_bytes(blob)
            receipt = d / "samples.json"
            receipt.write_text(json.dumps({"快取檔": [{"來源": "sample.bin", "SHA256": hashlib.sha256(blob).hexdigest()}]}))
            cmd = [sys.executable, "-B", "-m", "scripts.offline_sweep", "--cache-dir", str(d),
                   "--receipt", str(receipt), "--batches", "65536", "--first-batch", "65535"]
            got = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(got.returncode, 0, got.stderr)
            lines = [json.loads(l) for l in got.stdout.splitlines()]
            self.assertEqual(lines[-1]["狀態"], "完成")
            self.assertEqual(lines[-1]["期間封包案例"], 1)
            self.assertEqual(lines[-1]["期間回覆案例"], 1)
            self.assertEqual(lines[-1]["期間資源位元組案例"], 1)
            self.assertEqual(lines[0]["各錶面待覆蓋位元組"], {"sample.bin": 21})
            receipt.write_text(json.dumps({"快取檔": [{"來源": "sample.bin", "SHA256": "0"*64}]}))
            bad = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("指紋", bad.stderr)
