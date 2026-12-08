"""以自製色彩字和合成範本驗證背景、預覽與校驗。"""

import struct
import unittest
import zlib

import watchface


WIDTH = 240
HEIGHT = 280


def overlay():
    rgba = bytearray(WIDTH * HEIGHT * 4)
    rgba[4:8] = bytes((248, 0, 8, 255))
    rgba[8:12] = bytes((0, 255, 0, 128))
    return rgba


def row(kind, resource, width=WIDTH, height=HEIGHT):
    return dict(zip(watchface.ITEM_FIELDS, (kind, width, resource, height, 0, 0, 0, 1, 0, 0, 0)))


class BuildWatchfaceTests(unittest.TestCase):
    def test_blank_prototype_contains_two_matching_images_and_valid_crc(self):
        from scripts.build_watchface import build

        data = build(overlay(), dial_id=54321001)
        info = watchface.inspect(data)
        self.assertEqual(info["dial_id"], 54321001)
        self.assertEqual({item["type"] for item in info["items"]}, {10, 17})
        self.assertLess(len(data), 1024**2)
        stored, = struct.unpack_from("<I", data, 8)
        self.assertEqual(stored, zlib.crc32(data[24:]))
        manifest, pad, resources = watchface.unpack(data)
        self.assertEqual(watchface.repack(manifest, pad, resources), data)
        for item in info["items"]:
            words = watchface.image_words(data, info, item)
            self.assertEqual(words[:8], bytes.fromhex("0000 f801 0400 0000"))
        self.assertEqual(watchface.preview_pixels(data, info)[:2], (WIDTH, HEIGHT))

    def test_template_edits_only_independent_images_and_preserves_unknown_bit(self):
        from scripts.build_watchface import build

        red = watchface.rle_frame(WIDTH, HEIGHT, bytes.fromhex("f820") * WIDTH * HEIGHT)
        blue = watchface.rle_frame(WIDTH, HEIGHT, bytes.fromhex("003f") * WIDTH * HEIGHT)
        other = bytes.fromhex("2871 0304")
        manifest = {"schema": 1, "dial_id": 200, "width": WIDTH, "height": HEIGHT,
                    "compression": 0x02ff0101, "extra": 0xffffff04, "resource_count": 3,
                    "items": [row(10, 0), row(17, 1), row(4, 2, 1, 2), row(5, 2, 1, 2)]}
        source = watchface.repack(manifest, b"pad", [red, blue, other])
        copy = build(overlay(), template=source)
        new_manifest, pad, resources = watchface.unpack(copy)
        self.assertEqual((new_manifest, pad, resources[2]), (manifest, b"pad", other))
        info = watchface.inspect(copy)
        preview, background = info["items"][:2]
        self.assertEqual(watchface.image_words(copy, info, preview)[:4], bytes.fromhex("f820 f821"))
        self.assertEqual(watchface.image_words(copy, info, background)[:4], bytes.fromhex("003f f821"))
        self.assertEqual(watchface.unpack(source)[2], [red, blue, other])

    def test_template_overlapping_resources_and_wrong_canvas_are_rejected(self):
        from scripts.build_watchface import build

        prototype = build(overlay())
        manifest, pad, resources = watchface.unpack(prototype)
        manifest["items"].append(row(4, 0, 8, 12))
        shared = watchface.repack(manifest, pad, resources)
        for canvas, template in ((bytes(4), None), (overlay(), shared)):
            with self.assertRaises(ValueError):
                build(canvas, template=template)

    def test_template_with_unknown_internal_frame_data_cannot_be_silently_reencoded(self):
        from scripts.build_watchface import build

        prototype = build(overlay())
        manifest, pad, resources = watchface.unpack(prototype)
        trailing = bytearray(resources[0] + bytes.fromhex("deadbeef"))
        struct.pack_into("<I", trailing, 0, len(trailing) - 4)
        resources[0] = trailing
        source = watchface.repack(manifest, pad, resources)
        with self.assertRaisesRegex(ValueError, "掃描列"):
            build(overlay(), template=source)

    def test_exact_device_budget_and_one_byte_over(self):
        from scripts.build_watchface import build

        transparent = bytes(WIDTH * HEIGHT * 4)
        original = build(transparent)
        manifest, padding, resources = watchface.unpack(original)
        for difference in (-1, 0, 1):
            with self.subTest(difference=difference):
                size = 1024**2 + difference
                template = watchface.repack(manifest, padding + bytes(size - len(original)), resources)
                if difference > 0:
                    with self.assertRaisesRegex(ValueError, "超過.*1 MiB"):
                        build(transparent, template=template)
                    continue
                self.assertEqual(build(transparent, template=template), template)
                self.assertEqual(len(template), size)
                damaged = template[:-1] + bytes([template[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, "CRC32"):
                    build(transparent, template=damaged)
