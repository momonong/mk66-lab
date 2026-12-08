"""合成 Android H4 連線與 bugreport，驗證同連線的服務探索及私有資料遮蔽。"""

import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID
import zipfile

from test_hci_trace import (
    OTHER, SECRET, TARGET, acl, att, capture, connection, disconnection, example_capture, l2cap, record,
)


ROOT = Path(__file__).resolve().parents[1]
SERVICE = UUID("000002fd-3c17-d293-8e48-14fe2e4da212").bytes[::-1]
MEMBER = "FS/data/misc/bluetooth/logs/btsnoop_hci.log"
LAST = MEMBER + ".last"
KEY = 0x16
WRITE = 0x25
NOTIFY = 0x28


def discovery(handle=KEY, *, service=SERVICE, char16=True):
    # 一筆 128-bit primary service 與兩筆 characteristic 宣告。測試位址全為合成資料。
    req = att(handle, bytes.fromhex("10 01 00 ff ff 00 28"))
    rsp = att(handle, bytes.fromhex("11 14 20 00 30 00") + service, 1)
    char_req = att(handle, bytes.fromhex("08 20 00 30 00 03 28"))
    decls = bytearray((9, 7 if char16 else 21))
    for decl, value, prop, uid in ((0x24, WRITE, 0x0c, 0xfd03), (0x27, NOTIFY, 0x10, 0xfd04)):
        decls.extend(struct.pack("<HBH", decl, prop, value))
        value_uuid = (struct.pack("<H", uid) if char16 else
                      UUID(f"0000{uid:04x}-0000-1000-8000-00805f9b34fb").bytes[::-1])
        decls.extend(value_uuid)
    return [req, rsp, char_req, att(handle, bytes(decls), 1)]


def endpoint(value, *, notify=False, attr=None, handle=KEY):
    attr = attr if attr is not None else (NOTIFY if notify else WRITE)
    return att(handle, struct.pack("<BH", 0x1b if notify else 0x12, attr) + value, int(notify))


def diagnostic(path, *args):
    command = [sys.executable, "-B", "-m", "scripts.pixel_sync", str(path), *map(str, args)]
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True)


def examine(blob, *flags):
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "not-for-sharing.log"
        path.write_bytes(blob)
        got = diagnostic(path, "--peer", TARGET, *flags)
        if got.returncode:
            raise AssertionError(got.stderr)
        return json.loads(got.stdout), got.stdout


class PixelSyncTests(unittest.TestCase):
    def test_security_milestones_keep_layer_code_and_elapsed_time(self):
        report, _ = examine(example_capture())
        rows = report["security_timing"]["milestones"]
        self.assertEqual([(r["event"], r["since_connect_us"]) for r in rows[4:7]], [
            ("smp.pairing_failed", 400), ("hci.encryption_change", 500),
            ("att.error_response", 600),
        ])
        for row, field in zip(rows[4:7], ("reason_code", "status_code", "error_code")):
            self.assertEqual(row["details"][field], "0x05")
            self.assertEqual(row["since_previous_milestone_us"], 100)

    def test_selected_connection_starts_its_own_timing(self):
        blob = capture(connection(KEY), disconnection(KEY), connection(KEY))
        report, _ = examine(blob, "--connection", 2)
        timing = report["security_timing"]
        self.assertEqual(timing["connection"], 2)
        self.assertFalse(timing["closed"])
        self.assertEqual([row["since_connect_us"] for row in timing["milestones"]], [0])
        self.assertEqual(timing["milestones"][0]["t_us"], 200)
        self.assertIsNone(examine(blob, "--list-connections")[0]["security_timing"])

    def test_clock_regression_withholds_duration_and_preserves_record_order(self):
        blob = capture(connection(KEY), disconnection(KEY), step=-10)
        timing = examine(blob)[0]["security_timing"]
        self.assertEqual([r["t_us"] for r in timing["milestones"]], [0, -10])
        self.assertEqual(timing["capture_clock_regressions"], 1)
        self.assertTrue(all(r["since_connect_us"] is None for r in timing["milestones"]))

    def test_fd03_fd04_require_discovery_and_keep_directions_separate(self):
        outgoing = struct.pack("<BBHH", 0xaa, 3, len(SECRET) + 2, 0x4567) + SECRET
        incoming = bytes.fromhex("aa 08 02 00 34 12")
        packets = [connection(KEY), endpoint(incoming), *discovery(), endpoint(outgoing[:3]),
                   endpoint(incoming, notify=True), endpoint(outgoing[3:]), disconnection(KEY)]
        report, raw = examine(capture(*packets))
        result = report["bbpro"]
        self.assertEqual(result["fd03_handle"], "0x0025")
        self.assertEqual(result["fd04_handle"], "0x0028")
        frames = [(r["characteristic"], r["command_id"], r["parameter_length"])
                  for r in result["frames"]]
        self.assertEqual(frames, [("FD04", "0x1234", 0), ("FD03", "0x4567", len(SECRET))])
        self.assertNotIn(SECRET.decode(), raw)
        self.assertNotIn(SECRET.hex(), raw)
        self.assertNotIn(TARGET.lower(), raw.lower())

    def test_ack_notification_reports_only_verified_fields_across_fragments(self):
        fields = struct.pack("<HB", 0x1234, 7)
        header = struct.pack("<BBHH", 0xaa, 5, 2 + len(fields) + len(SECRET), 0)
        packet = header + fields + SECRET
        report, raw = examine(capture(
            connection(KEY), *discovery(), endpoint(packet[:7], notify=True),
            endpoint(packet[7:], notify=True), disconnection(KEY),
        ))
        frames = report["bbpro"]["frames"]
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["att_operation"], "Handle Value Notification")
        self.assertEqual(frames[0]["ack"], {"command_id": "0x1234", "status_byte": "0x07"})
        self.assertEqual(frames[0]["parameter_length"], len(fields) + len(SECRET))
        self.assertNotIn(SECRET.decode(), raw)
        self.assertNotIn(SECRET.hex(), raw)

    def test_128_bit_declarations_and_fragmented_acl(self):
        outgoing = bytes.fromhex("aa ff 04 00 77 66 11 22")
        wire = l2cap(4, struct.pack("<BH", 0x52, WRITE) + outgoing)
        chunks = [wire[:4], wire[4:6], wire[6:9], wire[9:]]
        records = [(acl(KEY, part, 2 if i == 0 else 1), 0) for i, part in enumerate(chunks)]
        declarations = discovery(char16=False)
        char_wire = declarations.pop()[0][5:]
        declarations.extend([(acl(KEY, char_wire[:5]), 1), (acl(KEY, char_wire[5:], 1), 1)])
        report, _ = examine(capture(connection(KEY), *declarations, *records, disconnection(KEY)))
        self.assertEqual(report["bbpro"]["frames"][0]["command_id"], "0x6677")

    def test_unrelated_service_or_unpaired_declaration_cannot_map_handles(self):
        unknown_service = discovery(service=bytes(16))
        for declarations in (unknown_service, discovery()[1:], discovery()[:2] + discovery()[3:]):
            with self.subTest(count=len(declarations)):
                write = endpoint(bytes.fromhex("aa 00 02 00 22 11"))
                report, _ = examine(capture(connection(KEY), *declarations, write, disconnection(KEY)))
                self.assertEqual(report["bbpro"]["frames"], [])
                self.assertIsNone(report["bbpro"]["fd03_handle"])

    def test_peer_and_connection_epoch_must_match_even_on_reused_handles(self):
        msg = bytes.fromhex("aa 00 02 00 22 11")
        captured = capture(
            connection(KEY, OTHER), *discovery(), endpoint(msg), disconnection(KEY),
            connection(KEY), *discovery(), endpoint(msg), disconnection(KEY),
            connection(KEY), endpoint(msg), disconnection(KEY),
        )
        first, _ = examine(captured, "--connection", "1")
        second, _ = examine(captured, "--connection", "2")
        self.assertEqual(len(first["bbpro"]["frames"]), 1)
        self.assertEqual(second["bbpro"]["frames"], [])
        self.assertEqual(second["bbpro"]["connection"], 2)

    def test_all_connections_match_each_separate_analysis(self):
        msg = bytes.fromhex("aa 00 02 00 22 11")
        blob = capture(
            connection(KEY), *discovery(), endpoint(msg), disconnection(KEY),
            connection(KEY), endpoint(msg), disconnection(KEY),
        )
        combined, _ = examine(blob, "--all-connections")
        self.assertIsNone(combined["bbpro"])
        for number, detail in enumerate(combined["connection_details"], start=1):
            individual, _ = examine(blob, "--connection", str(number))
            self.assertEqual(detail["bbpro"], individual["bbpro"])
            self.assertEqual(detail["security_timing"], individual["security_timing"])
        self.assertEqual(len(combined["connection_details"]), 2)

    def test_incomplete_or_malformed_value_is_reported_without_guessing_a_frame(self):
        good = bytes.fromhex("aa 00 02 00 22 11")
        report, _ = examine(capture(connection(KEY), *discovery(), endpoint(good[:4]), disconnection(KEY)))
        self.assertEqual(report["bbpro"]["frames"], [])
        self.assertIn("incomplete_frame_fd03", report["bbpro"]["gaps"])
        invalid = capture(connection(KEY), *discovery(), endpoint(b"X" + good), endpoint(good),
                          disconnection(KEY))
        report, _ = examine(invalid)
        self.assertEqual(report["bbpro"]["frames"], [])
        self.assertIn("invalid_frame_fd03", report["bbpro"]["gaps"])

    def test_writer_drops_cannot_complete_a_frame_across_missing_data(self):
        good = bytes.fromhex("aa 00 02 00 22 11")
        initial = capture(connection(KEY), *discovery(), endpoint(good[:3]))
        packet, flags = endpoint(good[3:])
        report, _ = examine(initial + record(packet, flags, 0x00dcddb30f300001, drops=1))
        self.assertEqual(report["bbpro"]["frames"], [])
        self.assertIn("writer_drops", report["bbpro"]["gaps"])

    def test_bugreport_reads_only_supported_exact_member_and_reports_missing_capture(self):
        blob = capture(connection(KEY), *discovery(), disconnection(KEY))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "private-bugreport.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(MEMBER, blob)
                archive.writestr(LAST, b"old")
                archive.writestr("private/account", SECRET)
            ok = diagnostic(path, "--peer", TARGET)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout)["bbpro"]["fd04_handle"], "0x0028")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("arbitrary/btsnoop_hci.log", blob)
            bad = diagnostic(path, "--peer", TARGET)
            self.assertNotEqual(bad.returncode, 0)
            self.assertNotIn(str(path), bad.stderr)
            self.assertNotIn("Traceback", bad.stderr)

    def test_list_connections_works_before_choosing_epoch_from_bugreport(self):
        blob = capture(connection(KEY), disconnection(KEY), connection(KEY), disconnection(KEY))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(MEMBER, blob)
            first = diagnostic(path, "--peer", TARGET, "--list-connections")
            self.assertEqual(first.returncode, 0, first.stderr)
            summary = json.loads(first.stdout)
            self.assertEqual([c["id"] for c in summary["timeline"]["connections"]], [1, 2])
            self.assertIsNone(summary["bbpro"])
            self.assertNotEqual(diagnostic(path, "--peer", TARGET).returncode, 0)
            self.assertNotEqual(diagnostic(path, "--peer", TARGET, "--connection", "3").returncode, 0)

    def test_fd03_is_observed_outgoing_and_peer_rejection_breaks_fragment_chain(self):
        frame = bytes.fromhex("aa 00 02 00 22 11")
        reject = att(KEY, struct.pack("<BBHB", 1, 0x12, WRITE, 0x05), 1)
        report, _ = examine(capture(
            connection(KEY), *discovery(), endpoint(frame), endpoint(frame[:3]),
            reject, endpoint(frame[3:]), disconnection(KEY),
        ))
        result = report["bbpro"]
        self.assertEqual(len(result["frames"]), 1)
        self.assertEqual(result["frames"][0]["att_operation"], "Write Request")
        self.assertIn("write_request_rejected_fd03", result["gaps"])

    def test_wrong_direction_and_duplicate_uuid_do_not_confirm_target_data(self):
        msg = bytes.fromhex("aa 00 02 00 22 11")
        repeat = discovery()[2:3]
        # 同一服務另宣告一個不同的 FD03 value，歸屬已不唯一。
        repeat.append(att(KEY, bytes.fromhex("09 07 29 00 0c 2a 00 03 fd"), 1))
        report, _ = examine(capture(
            connection(KEY), *discovery(), endpoint(msg, notify=True, attr=WRITE),
            endpoint(msg, attr=NOTIFY), *repeat, endpoint(msg), disconnection(KEY),
        ))
        self.assertFalse(report["bbpro"]["frames"])
        self.assertIn("ambiguous_characteristic", report["bbpro"]["gaps"])
        self.assertIsNone(report["bbpro"]["fd03_handle"])

    def test_second_connection_frame_timestamp_uses_same_origin_as_att_timeline(self):
        frame = bytes.fromhex("aa 00 02 00 22 11")
        events = [connection(KEY), disconnection(KEY), connection(KEY), *discovery(),
                  endpoint(frame), disconnection(KEY)]
        report, _ = examine(capture(*events), "--connection", "2")
        sent = next(e for e in report["timeline"]["events"]
                    if e["connection"] == 2 and e["details"].get("operation") == "Write Request")
        self.assertEqual(report["bbpro"]["frames"][0]["t_us"], sent["t_us"])

    def test_unreadable_deflate_member_reports_only_a_safe_diagnostic(self):
        blob = capture(connection(KEY), disconnection(KEY))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken-private-archive.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(MEMBER, blob)
                offset = archive.getinfo(MEMBER).header_offset
            buf = bytearray(path.read_bytes())
            name_size, extra_size = struct.unpack_from("<HH", buf, offset + 26)
            first_byte = offset + 30 + name_size + extra_size
            # DEFLATE 的 block type 3 無效，ZIP 目錄與檔名保持完整。
            buf[first_byte] |= 7
            path.write_bytes(buf)
            result = diagnostic(path, "--peer", TARGET)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("Traceback", result.stderr)
            self.assertNotIn(str(path), result.stderr)
