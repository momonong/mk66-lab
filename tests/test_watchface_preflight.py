import struct
import unittest

from scripts.build_watchface import HEIGHT, MAX_DIAL_BYTES, WIDTH, build
from scripts.watchface_preflight import inspect_dial
from test_build_watchface import row
import watchface


class WatchfacePreflightTests(unittest.TestCase):
    def setUp(self):
        self.original = build(bytes(WIDTH * HEIGHT * 4))
        self.manifest, self.padding, self.resources = watchface.unpack(self.original)

    def test_exact_limit_and_crc32_both_checked(self):
        size = MAX_DIAL_BYTES - len(self.original)
        at_limit = watchface.repack(self.manifest, bytes(size), self.resources)
        self.assertEqual(inspect_dial(at_limit)['容量餘額'], 0)
        too_large = watchface.repack(self.manifest, bytes(size + 1), self.resources)
        with self.assertRaisesRegex(ValueError, '1 MiB'):
            inspect_dial(too_large)
        with self.assertRaisesRegex(ValueError, 'CRC32'):
            inspect_dial(at_limit[:-1] + bytes([at_limit[-1] ^ 1]))

    def test_second_frame_checked_even_with_valid_container_crc(self):
        tile = watchface.rle_frame(1, 1, b'\x00\x00')
        self.manifest['items'].extend([dict(row(4, 2, 1, 1), count=2), dict(row(5, 2, 1, 1), count=2)])
        self.manifest['resource_count'] = 3
        valid = watchface.repack(self.manifest, self.padding, self.resources + [tile + tile])
        report = inspect_dial(valid)
        self.assertEqual(report['已驗證實體影格'], 4)
        self.assertEqual(report['跨表項共用資源'], 1)
        damaged = bytearray(tile)
        struct.pack_into('<I', damaged, 4, 0)
        bad = watchface.repack(self.manifest, self.padding, self.resources + [tile + damaged])
        self.assertTrue(watchface.inspect(bad)['crc32_valid'])
        with self.assertRaisesRegex(ValueError, '掃描列'):
            inspect_dial(bad)

    def test_preview_and_background_must_use_full_screen_separate_resources(self):
        self.manifest['items'][0]['x'] = 1
        moved = watchface.repack(self.manifest, self.padding, self.resources)
        with self.assertRaisesRegex(ValueError, '全螢幕'):
            inspect_dial(moved)
