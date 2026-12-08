"""驗證顯存不足時的 CPU 接手與非顯存錯誤處理。"""

import hashlib
from pathlib import Path
import struct
import subprocess
import unittest
from unittest.mock import Mock, patch


class GPUChecksTests(unittest.TestCase):
    def test_low_free_memory_skips_cuda_before_context(self):
        from scripts import gpu_checks as checks

        cuda = Mock()
        with patch.object(checks, "free_mib", return_value=842):
            result, reason = checks.try_cuda(cuda)
        cuda.assert_not_called()
        self.assertIsNone(result)
        self.assertIn("842", reason)

    def test_cuda_capacity_exits_are_recoverable_but_other_errors_surface(self):
        from scripts import gpu_checks as checks

        with patch.object(checks, "free_mib", return_value=8192):
            cuda = Mock(side_effect=checks.CudaCapacity("CUDA 初始化時顯存不足"))
            report = checks.check_image(cuda=cuda)
            self.assertEqual(report["後端"], "CPU")
            self.assertIn("初始化", report["原因"])
            cuda.side_effect = RuntimeError("不預期的裝置錯誤")
            with self.assertRaisesRegex(RuntimeError, "裝置錯誤"):
                checks.check_image(cuda=cuda)

    def test_image_batches_and_the_cpu_reference_have_exact_coverage(self):
        from scripts import gpu_checks as checks

        self.assertEqual(list(checks.row_batches(100)), [(0, 100), (100, 100), (200, 80)])
        checks_bytes = (struct.pack("<H", 0x2301) * 240
                        + struct.pack("<H", 0x2300) * (240 * 279))
        self.assertEqual(checks.check_image()["SHA256"], hashlib.sha256(checks_bytes).hexdigest())

    def test_fixed_crc_vectors_and_child_oom_status(self):
        from scripts import gpu_checks as checks

        sample = bytearray(checks.SAMPLE_BYTES)
        sample[checks.CRC_OFFSET:checks.CRC_OFFSET + 3] = bytes.fromhex("1dbc0b")
        with patch.object(checks, "free_mib", return_value=8192), patch.object(
            checks.subprocess, "run", return_value=subprocess.CompletedProcess([], 75, b"", b""),
        ):
            report = checks.check_crc(bytes(sample), executable=Path("/test/cuda"))
        self.assertEqual(report["後端"], "CPU")
        self.assertEqual(report["儲存CRC16"], "bc1d")
        self.assertEqual([r["CRC16"] for r in report["結果"][:6]],
                         ["bb3d", "4b37", "31c3", "29b1", "2189", "906e"])
        self.assertEqual(len(report["結果"]), 24)

    def test_cuda_image_result_must_match_reference(self):
        from scripts import gpu_checks as checks

        with patch.object(checks, "free_mib", return_value=8192):
            with self.assertRaisesRegex(ValueError, "CPU"):
                checks.check_image(cuda=lambda: b"mismatch")

    def test_success_exit_without_a_json_result_is_a_validation_error(self):
        from scripts import gpu_checks as checks

        sample = bytearray(checks.SAMPLE_BYTES)
        sample[checks.CRC_OFFSET + 2] = 11
        with patch.object(checks, "free_mib", return_value=8192), patch.object(
            checks.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"null", b""),
        ):
            with self.assertRaisesRegex(ValueError, "CUDA CRC"):
                checks.check_crc(bytes(sample), executable=Path("/test/cuda"))
