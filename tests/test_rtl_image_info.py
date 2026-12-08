from hashlib import md5, sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[1] / "scripts" / "rtl_image_info.py"
MP_TAG = bytes.fromhex("0100020003020004")
PAYLOAD = b"synthetic fixture\x01\x02\x03"


def fixture(*, mp=True, ic_type=0x0B, image_id=0x2793, flags=0x0101,
            payload=PAYLOAD, declared_size=None, signature=b"\xa1", stored_crc16=0x1234,
            execution_base=0x02008400, image_base=0x02008000, rom_id=bytes(16), flash_units=0):
    # 合成欄位，沒有使用 SDK 或 APK 的原始素材。
    header = bytearray(1024)
    header[16:16 + len(signature)] = signature
    if declared_size is None:
        declared_size = len(payload)
    struct.pack_into("<HBBHHI", header, 304, stored_crc16, ic_type, 0, flags, image_id, declared_size)
    header[316:332] = rom_id
    struct.pack_into("<4I", header, 332, execution_base, 0x02008400, 0, image_base)
    struct.pack_into("<H", header, 350, flash_units)
    struct.pack_into("<I", header, 352, 0x5A5A12A5)
    struct.pack_into("<I", header, 372, 0x02008400)
    struct.pack_into("<2I", header, 400, 0x00203021, 0x12345678)
    header[272:304] = sha256(header[304:] + payload).digest()
    image = header + payload
    return bytes(MP_TAG.ljust(512, b"\0") + image if mp else image)


class RTLImageTests(unittest.TestCase):
    def test_rom_and_flash_declarations_separated_from_board_verification(self):
        from scripts.rtl_image_info import inspect

        rom_id = bytes(range(16))
        report = inspect(BytesIO(fixture(rom_id=rom_id, flash_units=1024)))
        self.assertEqual(report['rom_abi']['header_uuid_hex'], rom_id.hex())
        self.assertFalse(report['rom_abi']['device_match_verified'])
        self.assertEqual(report['flash_layout']['header_declared_bytes'], 4 * 1024**2)
        self.assertIsNone(report['flash_layout']['device_capacity_bytes'])
        for blank in (bytes(16), b'\xff' * 16):
            report = inspect(BytesIO(fixture(rom_id=blank)))
            self.assertIsNone(report['rom_abi']['header_uuid_hex'])
            self.assertIsNone(report['flash_layout']['header_declared_bytes'])

    def test_mp_and_raw_images_report_scope_and_security(self):
        from scripts.rtl_image_info import inspect

        for mp in (True, False):
            with self.subTest(mp=mp):
                source = fixture(mp=mp)
                result = inspect(BytesIO(source))
                offset = 512 if mp else 0
                self.assertEqual(result["header_offset"], offset)
                self.assertEqual(result["header_bytes"], 1024)
                self.assertEqual(result["payload_bytes"], len(PAYLOAD))
                self.assertEqual(result["image_id"], "0x2793")
                self.assertEqual(result["sha256"], sha256(source).hexdigest())
                self.assertEqual(result["embedded_sha256"]["coverage_start"], offset + 304)
                self.assertEqual(result["embedded_sha256"]["coverage_bytes"], len(source) - offset - 304)
                self.assertTrue(result["embedded_sha256"]["matches"])
                self.assertEqual(result["crc16"], {"stored": "0x1234", "verified": False})
                self.assertTrue(result["signature_field_present"])
                self.assertFalse(result["signature_verified"])
                self.assertEqual(result["device_secure_boot"], "未知")
                self.assertEqual(result["image_base"], "0x02008000")
                self.assertEqual(result["execution_base"], "0x02008400")
                self.assertEqual(result["xip_layout"]["execution_file_offset"], offset + 1024)
                self.assertTrue(result["xip_layout"]["execution_address_in_payload"])

    def test_execution_boundaries_and_32_bit_mapping_overflow(self):
        from scripts.rtl_image_info import inspect

        start = 0x02008400
        for pc, base, fits, file_offset in (
            (start - 1, 0x02008000, True, None),
            (start + 2, 0x02008000, True, 1538),
            (start + len(PAYLOAD) - 1, 0x02008000, True, 1536 + len(PAYLOAD) - 1),
            (start + len(PAYLOAD), 0x02008000, True, None),
            (0xffffffff, 0xffffffff - 1024 + 1, False, None),
        ):
            with self.subTest(pc=pc, base=base):
                report = inspect(BytesIO(fixture(execution_base=pc, image_base=base)))
                layout = report["xip_layout"]
                self.assertEqual(layout["mapping_fits_32_bit"], fits)
                self.assertEqual(layout["execution_file_offset"], file_offset)
                self.assertEqual(layout["execution_address_in_payload"], file_offset is not None)

    def test_empty_signature_field_is_not_a_verified_signature(self):
        from scripts.rtl_image_info import inspect

        for signature in (bytes(256), b"\xff" * 256):
            with self.subTest(first_byte=signature[0]):
                result = inspect(BytesIO(fixture(signature=signature)))
                self.assertFalse(result["signature_field_present"])
                self.assertFalse(result["signature_verified"])

    def test_truncation_trailing_bytes_and_declared_length_error(self):
        from scripts.rtl_image_info import inspect

        source = fixture()
        for data, error in (
            (source[:1000], "不支援或標頭不完整"),
            (source[:-1], "檔案長度"),
            (source + b"\x00", "檔案長度"),
            (fixture(declared_size=0), "payload 長度"),
            (fixture(declared_size=0xFFFFFFFF), "檔案長度"),
        ):
            with self.subTest(length=len(data), error=error):
                with self.assertRaisesRegex(ValueError, error):
                    inspect(BytesIO(data))

    def test_payload_or_control_corruption_fails_embedded_sha256(self):
        from scripts.rtl_image_info import inspect

        for position in (512 + 304, -1):
            with self.subTest(position=position):
                data = bytearray(fixture())
                data[position] ^= 1
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    inspect(BytesIO(data))

    def test_chunked_read_includes_the_end_of_the_image(self):
        from scripts.rtl_image_info import inspect

        data = fixture(payload=b"123456789" * 20000)
        digest = md5(data, usedforsecurity=False).hexdigest()
        result = inspect(BytesIO(data), name=f"demo_MP-v1-{digest}.bin")
        self.assertEqual(result["sha256"], sha256(data).hexdigest())
        self.assertTrue(result["filename_md5"]["matches"])
        self.assertEqual(result["crc16_arc_candidate"]["computed"], "0xa218")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            inspect(BytesIO(data[:-1] + b"\x00"))

    def test_arc_candidate_reports_match_and_mismatch_in_each_container(self):
        from scripts.rtl_image_info import inspect

        for mp in (True, False):
            for stored_value in (0x6FD7, 0x1234):
                with self.subTest(mp=mp, stored_value=stored_value):
                    data = fixture(mp=mp, stored_crc16=stored_value)
                    result = inspect(BytesIO(data))
                    self.assertTrue(result["embedded_sha256"]["matches"])
                    self.assertFalse(result["crc16"]["verified"])
                    self.assertEqual(
                        result["crc16_arc_candidate"],
                        {
                            "algorithm": "CRC-16/ARC",
                            "coverage_start": 818 if mp else 306,
                            "coverage_end_exclusive": len(data),
                            "computed": "0x6fd7",
                            "matches": stored_value == 0x6FD7,
                        },
                    )

    def test_different_families_types_or_layouts_are_rejected(self):
        from scripts.rtl_image_info import inspect

        for data in (
            b"PK\x03\x04" + bytes(2000),
            fixture(ic_type=0x09),
            fixture(image_id=0x2790),
            fixture(flags=0x0103),
            fixture(flags=0x0901),
            b"\x00" + fixture()[1:],
        ):
            with self.subTest(leading_bytes=data[:4].hex()):
                with self.assertRaises(ValueError):
                    inspect(BytesIO(data))

    def test_md5_matches_mp_filename_when_present(self):
        from scripts.rtl_image_info import inspect

        source = fixture()
        digest = md5(source, usedforsecurity=False).hexdigest()
        result = inspect(BytesIO(source), name=f"demo_MP-v1-{digest}.bin")
        self.assertTrue(result["filename_md5"]["matches"])
        self.assertIsNone(inspect(BytesIO(source))["filename_md5"]["matches"])

        changed_prefix = bytearray(source)
        changed_prefix[200] ^= 1
        with self.assertRaisesRegex(ValueError, "檔名 MD5"):
            inspect(BytesIO(changed_prefix), name=f"demo_MP-v1-{digest}.bin")

    def test_cli_returns_json_only_for_checked_files(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "test.bin")
            source = fixture()
            path.write_bytes(source)
            command = [sys.executable, "-B", str(CLI), str(path)]
            success = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(success.returncode, 0, success.stderr)
            self.assertEqual(json.loads(success.stdout)["sha256"], sha256(source).hexdigest())
            self.assertEqual(path.read_bytes(), source)

            path.write_bytes("其他格式".encode())
            failure = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(failure.returncode, 0)
            self.assertEqual(failure.stdout, "")
            self.assertIn("不支援或標頭不完整", failure.stderr)
