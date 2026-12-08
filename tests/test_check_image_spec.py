from io import BytesIO
import unittest

from scripts.check_image_spec import check
from test_rtl_image_info import PAYLOAD, fixture


class ImageSpecTests(unittest.TestCase):
    def test_neutral_image_preserves_uncertainty_about_boot(self):
        rom_id = bytes(range(16))
        result = check(BytesIO(fixture(rom_id=rom_id)))
        self.assertTrue(result['格式規則通過'])
        self.assertIsNone(result['規則']['應用程式分區容得下完整映像'])
        self.assertIsNone(result['規則']['Flash 版面宣告容得下完整映像'])
        self.assertEqual(result['ROM UUID'], rom_id.hex())
        self.assertFalse(result['簽章已驗證'])
        self.assertEqual(result['實錶可開機'], '未知')

    def test_reference_region_exact_boundary_and_one_byte_short(self):
        base = 0x02008000
        image_end = base + 1024 + len(PAYLOAD)
        for end in (image_end, image_end - 1):
            with self.subTest(end=end):
                result = check(BytesIO(fixture()), region=(base, end))
                self.assertEqual(result['格式規則通過'], end == image_end)
        with self.assertRaisesRegex(ValueError, '分區'):
            check(BytesIO(fixture()), region=(base, base))

    def test_out_of_range_entry_or_declared_flash_too_small_is_rejected(self):
        result = check(BytesIO(fixture(execution_base=0x02008800)))
        self.assertFalse(result['規則']['入口落在映射內容範圍'])
        self.assertFalse(result['格式規則通過'])
        result = check(BytesIO(fixture(payload=bytes(4096), flash_units=1)))
        self.assertFalse(result['規則']['Flash 版面宣告容得下完整映像'])
        self.assertFalse(result['格式規則通過'])

    def test_integrity_error_stops_before_format_evaluation(self):
        binary = fixture()
        with self.assertRaisesRegex(ValueError, '內嵌 SHA-256'):
            check(BytesIO(binary[:-1] + bytes([binary[-1] ^ 1])))
