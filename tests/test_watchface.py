import struct
import unittest
import zlib

from watchface import inspect, preview_pixels, png_bytes


def fixture(compressed=False, corrupt_run=False):
    # One 2x1 preview with red and green pixels, synthetic (no vendor asset).
    pos = 50
    raw = bytes.fromhex("f80007c0")
    if compressed:
        run = bytes([0 if corrupt_run else 2, 1]) + raw
        raw = struct.pack("<II", 4 + len(run), 4) + run
    item = struct.pack("<HHIHHHHBBH4s", 10, 2, pos, 1, 0, 0, 0, 1, 1, 0, bytes(4))
    body = item + b"\0\0" + raw
    return struct.pack("<IIIHHII", 1, len(body), zlib.crc32(body), 2, 1,
                       0x02ff0101 if compressed else 0, 0) + body


class WatchfaceTests(unittest.TestCase):
    def test_raw_and_compressed_previews_agree(self):
        outputs = [preview_pixels(b, inspect(b)) for b in (fixture(), fixture(True))]
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], (2, 1, bytes([248, 0, 0, 0, 248, 0])))
        self.assertTrue(png_bytes(*outputs[0]).startswith(b"\x89PNG\r\n\x1a\n"))

    def test_corruption_and_truncation_rejected(self):
        data = fixture()
        for broken in (data[:-1], data[:-1] + b"\xff", bytes(24)):
            with self.assertRaises(ValueError):
                inspect(broken)

    def test_zero_length_run_cannot_loop_forever(self):
        data = fixture(True, True)
        with self.assertRaises(ValueError):
            preview_pixels(data, inspect(data))
