"""以手算、無裝置資訊的 BBPro 資料測試分段、長度與輸出邊界。"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from importlib import import_module, util


ROOT = Path(__file__).resolve().parents[1]
MODULE = "scripts.gloryfit_frames"
# 下列 command ID 與參數只用於測試長度和端序。
EMPTY = bytes.fromhex("aa 00 02 00 34 12")
DATA = bytes.fromhex("aa ff 07 00 67 45") + b"abcde"


class GloryFitFrameTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(util.find_spec(MODULE), "缺少離線 BBPro 解析函式庫")
        self.codec = import_module(MODULE)

    def test_little_endian_header_and_parameter_lengths(self):
        f = self.codec.parse_frame(DATA)
        self.assertEqual((f.sequence, f.command_id, f.payload_length, f.parameter_length), (255, 0x4567, 7, 5))
        self.assertEqual(self.codec.parse_frame(EMPTY).parameter_length, 0)

    def test_app_encoder_has_no_outer_checksum(self):
        same_shape = DATA[:-1] + b"Z"
        self.assertEqual(self.codec.parse_frame(DATA), self.codec.parse_frame(same_shape))
        with self.assertRaises(ValueError):
            self.codec.parse_frame(DATA + b"Z")

    def test_split_at_every_offset_and_join_frames(self):
        buf = DATA + EMPTY + DATA
        for cut in range(len(buf) + 1):
            with self.subTest(cut=cut):
                parser = self.codec.FrameStream()
                frames = parser.feed(buf[:cut]) + parser.feed(buf[cut:])
                parser.finish()
                self.assertEqual([(f.sequence, f.command_id) for f in frames],
                                 [(255, 0x4567), (0, 0x1234), (255, 0x4567)])

    def test_truncation_and_bad_headers_are_not_silently_accepted(self):
        for n in range(len(DATA)):
            with self.subTest(n=n), self.assertRaises(ValueError):
                self.codec.parse_frame(DATA[:n])
        for raw in (b"\x55" + DATA[1:], bytes.fromhex("aa 04 00 00"), bytes.fromhex("aa 04 01 00 00")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.codec.parse_frame(raw)

    def test_zero_or_multiple_frames_are_not_a_single_frame(self):
        for raw in (b"", DATA + EMPTY):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                self.codec.parse_frame(raw)

    def test_incomplete_header_or_payload_and_embedded_sync(self):
        parser = self.codec.FrameStream()
        prefix = bytes.fromhex("aa 20 08 00 67 45")
        self.assertEqual(parser.feed(prefix + b"\xaa" * 5), [])
        with self.assertRaises(ValueError):
            parser.finish()
        frames = parser.feed(b"\xaa")
        self.assertEqual(frames[0].parameter_length, 6)
        parser.finish()

    def test_maximum_length_and_repeated_sequences(self):
        raw = bytes.fromhex("aa 00 ff ff 22 11") + bytes(65533)
        f = self.codec.parse_frame(raw)
        self.assertEqual((f.payload_length, f.parameter_length), (65535, 65533))
        s = self.codec.FrameStream()
        self.assertEqual([p.sequence for p in s.feed(EMPTY * 2)], [0, 0])
        s.finish()

    def test_cli_emits_metadata_only_and_rejects_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "private-value.bin"
            secret = b"fictional-private-payload"
            p.write_bytes(bytes((0xaa, 7, len(secret)+2, 0, 0x67, 0x45)) + secret + EMPTY)
            cmd = [sys.executable, "-B", "-m", MODULE, str(p)]
            success = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(success.returncode, 0, success.stderr)
            rows = [json.loads(line) for line in success.stdout.splitlines()]
            self.assertEqual(rows, [
                {"sequence": 7, "command_id": "0x4567", "payload_length": len(secret)+2, "parameter_length": len(secret)},
                {"sequence": 0, "command_id": "0x1234", "payload_length": 2, "parameter_length": 0},
            ])
            p.write_bytes(p.read_bytes()[:-1])
            bad = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, "")
            for value in (secret.decode(), secret.hex(), str(p), "Traceback"):
                self.assertNotIn(value, success.stdout + success.stderr + bad.stdout + bad.stderr)

    def test_empty_file_does_not_report_success(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "empty"
            p.touch()
            proc = subprocess.run([sys.executable, "-B", "-m", MODULE, str(p)],
                                  cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            self.assertNotIn(str(p), proc.stderr)

    def test_transport_ack_decodes_only_the_acknowledged_command_and_status(self):
        raw = bytes.fromhex("aa 02 09 00 00 00 78 56 03") + b"TAIL"
        for cut in range(len(raw) + 1):
            with self.subTest(cut=cut):
                stream = self.codec.FrameStream()
                frames = stream.feed(raw[:cut]) + stream.feed(raw[cut:])
                stream.finish()
                self.assertEqual(len(frames), 1)
                meta = frames[0].metadata()
                self.assertEqual(meta["ack"], {"command_id": "0x5678", "status_byte": "0x03"})
                self.assertEqual(meta["parameter_length"], 7)
                self.assertNotIn("TAIL", json.dumps(meta))

    def test_unavailable_ack_fields_are_distinct_from_a_zero_status(self):
        outer_only = self.codec.parse_frame(bytes.fromhex("aa 00 02 00 00 00"))
        complete = self.codec.parse_frame(bytes.fromhex("aa 00 05 00 00 00 00 00 00"))
        self.assertIsNone(outer_only.metadata()["ack"])
        self.assertEqual(complete.metadata()["ack"], {"command_id": "0x0000", "status_byte": "0x00"})
        self.assertNotIn("ack", self.codec.parse_frame(EMPTY).metadata())
