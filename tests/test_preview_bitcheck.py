"""在記憶體內測試單一色彩位元對預覽的影響。"""

import struct
import unittest
import zlib

from test_watchface import fixture


class PreviewBitTests(unittest.TestCase):
    def test_shared_row_and_repeated_color(self):
        from scripts.preview_bitcheck import check

        # 兩列共用一個色彩段，每列把同一色彩畫兩次。
        data = bytearray(fixture(True)[:50])
        struct.pack_into("<H", data, 14, 2)
        struct.pack_into("<H", data, 32, 2)
        data.extend(struct.pack("<III", 12, 8, 8) + bytes.fromhex("01 02 f8 00"))
        struct.pack_into("<II", data, 4, len(data) - 24, zlib.crc32(data[24:]))
        before = bytes(data)
        result = check(data)
        self.assertEqual(bytes(data), before)
        self.assertEqual(result["changed_pixels"], 4)
        self.assertEqual(result["changed_rows"], 2)
        self.assertEqual(result["distinct_row_offsets"], 1)
        self.assertEqual(result["first_run_repeat"], 2)

    def test_one_word_only_affects_expected_color_channel(self):
        from scripts.preview_bitcheck import check

        result = check(fixture(True))
        self.assertEqual(result["changed_pixels"], 1)
        self.assertEqual(result["first_pixel_rgb_before"], [248, 0, 0])
        self.assertEqual(result["first_pixel_rgb_after"], [248, 0, 8])

    def test_identical_rows_with_independent_storage_change_separately(self):
        from scripts.preview_bitcheck import check

        data = bytearray(fixture(True)[:50])
        struct.pack_into("<H", data, 14, 2)
        struct.pack_into("<H", data, 32, 2)
        data.extend(struct.pack("<III", 16, 8, 12) + bytes.fromhex("01 02 f8 00") * 2)
        struct.pack_into("<II", data, 4, len(data) - 24, zlib.crc32(data[24:]))
        result = check(data)
        self.assertEqual((result["changed_pixels"], result["changed_rows"]), (2, 1))
        self.assertEqual(result["distinct_row_offsets"], 2)

    def test_raw_or_invalid_rle_gets_a_diagnostic(self):
        from scripts.preview_bitcheck import check

        for data in (fixture(), fixture(True, True)):
            with self.assertRaises(ValueError):
                check(data)
