"""離線錶面容器驗證，使用獨立產生的表格與合成資源。"""

import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import zlib

import watchface


ROOT = Path(__file__).resolve().parents[1]


def sample():
    # 表格依序引用第二、第一、第二份資料，並含非零的保留欄、填補和尾端資料。
    header = struct.Struct("<IIIHHII")
    row = struct.Struct("<HHIHHHHBBH4s")
    base = header.size + 3 * row.size + 2 + 3
    first, second = b"first-data", b"second\x00tail"
    records = [
        row.pack(4, 3, base + len(first), 2, 5, 6, 0x1234, 2, 0xfe, 0xcafe, b"\x01\x02\xff\x80"),
        row.pack(17, 3, base, 2, 0, 1, 0, 1, 0, 0, bytes(4)),
        row.pack(5, 3, base + len(first), 2, 7, 9, 0, 2, 0, 0, bytes(4)),
    ]
    body = b"".join(records) + b"\0\0PAD" + first + second
    return header.pack(123, len(body), zlib.crc32(body), 240, 280, 0x02ff0101, 0xff001234) + body


def run_cli(*args):
    return subprocess.run([sys.executable, "-B", str(ROOT / "watchface.py"), *map(str, args)],
                          capture_output=True, text=True)


class WatchfaceRoundTripTests(unittest.TestCase):
    def test_cli_rebuilds_without_original_and_preserves_shared_offsets(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, folder, output = base / "original.bin", base / "parts", base / "rebuilt.bin"
            original = sample()
            source.write_bytes(original)
            result = run_cli("unpack", source, folder)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((folder / "padding.bin").read_bytes(), b"PAD")
            self.assertEqual((folder / "resource-000.bin").read_bytes(), b"first-data")
            self.assertEqual((folder / "resource-001.bin").read_bytes(), b"second\x00tail")
            manifest = json.loads((folder / "manifest.json").read_text())
            self.assertEqual([r["resource"] for r in manifest["items"]], [1, 0, 1])
            source.unlink()
            result = run_cli("repack", folder, output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_bytes(), original)

    def test_resizing_a_resource_moves_all_aliases_and_recomputes_crc(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "original"
            original.write_bytes(sample())
            bundle = root / "bundle"
            self.assertEqual(run_cli("unpack", original, bundle).returncode, 0)
            (bundle / "resource-000.bin").write_bytes(b"much-longer-image-data")
            result = run_cli("repack", bundle, root / "out")
            self.assertEqual(result.returncode, 0, result.stderr)
            updated = (root / "out").read_bytes()
            info = watchface.inspect(updated)
            a, b, c = [r["offset"] for r in info["items"]]
            self.assertEqual((a, c), (b + 22, b + 22))
            self.assertEqual(updated[b:a], b"much-longer-image-data")
            self.assertEqual(updated[a:], b"second\x00tail")
            self.assertEqual(struct.unpack_from("<II", updated, 4), (len(updated)-24, zlib.crc32(updated[24:])))

    def test_empty_table_preserves_remaining_padding(self):
        body = b"\0\0remaining"
        data = struct.pack("<IIIHHII", 1, len(body), zlib.crc32(body), 2, 1, 0, 0) + body
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "src").write_bytes(data)
            got = run_cli("unpack", base / "src", base / "parts")
            self.assertEqual(got.returncode, 0, got.stderr)
            self.assertEqual((base / "parts/padding.bin").read_bytes(), b"remaining")
            self.assertEqual(run_cli("repack", base / "parts", base / "out").returncode, 0)
            self.assertEqual((base / "out").read_bytes(), data)

    def test_existing_output_and_incomplete_bundle(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            src, out, folder = base / "src", base / "out", base / "parts"
            src.write_bytes(sample())
            out.write_bytes(b"keep")
            self.assertEqual(run_cli("unpack", src, folder).returncode, 0)
            self.assertNotEqual(run_cli("unpack", src, folder).returncode, 0)
            self.assertNotEqual(run_cli("repack", folder, out).returncode, 0)
            self.assertEqual(out.read_bytes(), b"keep")
            (folder / "resource-001.bin").unlink()
            failed = run_cli("repack", folder, base / "incomplete")
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn("Traceback", failed.stderr)
            self.assertFalse((base / "incomplete").exists())

    def test_rejects_damaged_or_ambiguous_manifests_before_publishing(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "parts"
            watchface.unpack_directory(sample(), folder)
            path = folder / "manifest.json"
            original = path.read_text()
            changes = (
                lambda m: m.update(schema=2),
                lambda m: m.update(width=True),
                lambda m: m["items"][0].update(type=0),
                lambda m: m["items"][0].update(resource=-1),
                lambda m: m["items"][0].update(copy_image=256),
                lambda m: m["items"][0].pop("clock_hands_le32"),
            )
            for change in changes:
                manifest = json.loads(original)
                change(manifest)
                path.write_text(json.dumps(manifest))
                result = run_cli("repack", folder, root / "out")
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse((root / "out").exists())
            # 合法 JSON 語法也可能巢狀過深，應回傳可讀的錯誤。
            path.write_text("[" * 50000 + "]" * 50000)
            result = run_cli("repack", folder, root / "out")
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("Traceback", result.stderr)

    def test_symlink_or_unlisted_resource_is_not_repacked(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "parts"
            watchface.unpack_directory(sample(), folder)
            spare = folder / "resource-002.bin"
            spare.write_bytes(b"unlisted")
            with self.assertRaises(ValueError):
                watchface.repack_directory(folder)
            spare.unlink()
            (root / "outside").write_bytes(b"outside")
            target = folder / "resource-000.bin"
            target.unlink()
            target.symlink_to(root / "outside")
            with self.assertRaises(ValueError):
                watchface.repack_directory(folder)

    def test_maximum_table_and_file_size_preserve_one_shared_block(self):
        for count, total in ((256, 8192), (1, 4 * 1024 * 1024)):
            with self.subTest(count=count, total=total):
                pos = 24 + count * 24 + 2
                row = struct.pack("<HHIHHHHBBH4s", 17, 1, pos, 1, 0, 0, 65535,
                                  1, 255, 65535, b"\x01\x02\xfe\xff")
                body = row * count + b"\0\0" + bytes(total - pos)
                source = struct.pack("<IIIHHII", 1, len(body), zlib.crc32(body),
                                     1, 1, 0xffffffff, 0xffffffff) + body
                parts, padding, resources = watchface.unpack(source)
                self.assertEqual(len(parts["items"]), count)
                self.assertEqual(len(resources), 1)
                self.assertEqual(watchface.repack(parts, padding, resources), source)
                if total == 4 * 1024 * 1024:
                    with self.assertRaises(ValueError):
                        watchface.repack(parts, b"X", resources)
