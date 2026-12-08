import json
from io import BytesIO
import unittest

from scripts.gatt_audit import audit, query_timing
from test_hci_trace import HEADER, SECRET, TARGET, att, capture, connection, record


class GattAuditTests(unittest.TestCase):
    def test_following_notification_with_intervening_write_is_only_a_candidate(self):
        packets = [connection(1), att(1, bytes.fromhex("12 12 00 a1")), att(1, b"\x13", 1),
                   att(1, bytes.fromhex("12 12 00 b2")), att(1, b"\x13", 1),
                   att(1, bytes.fromhex("1b 14 00 ab cd"), 1)]
        report = audit(BytesIO(capture(*packets)), TARGET)
        data, = query_timing(report)
        self.assertEqual(data["寫入開始至通知微秒"], 400)
        self.assertEqual(data["其間同 Handle 寫入次數"], 1)
        self.assertEqual(data["2-byte 通知觀察"], "同一連線中觀察到")
        self.assertFalse(data["可確認是 A1 回應"])

        packets.pop()
        report = audit(BytesIO(capture(*packets)), TARGET)
        data, = query_timing(report)
        self.assertEqual(data["2-byte 通知觀察"], "擷取中未觀察到")
        self.assertIsNone(data["寫入開始至通知微秒"])

    def test_explicit_uuid_and_benign_query(self):
        report = audit(BytesIO(capture(
            connection(1), att(1, bytes.fromhex("04 20 00 22 00")),
            att(1, bytes.fromhex("05 01 21 00 f1 33"), 1),
            att(1, bytes.fromhex("12 21 00 a1")), att(1, b"\x13", 1),
            att(1, b"\x12\x21\x00" + SECRET), att(1, b"\x13", 1),
        )), TARGET)
        rows = report["connections"][0]["operations"]
        benign, opaque = [r for r in rows if r["operation"] == "Write Request"]
        self.assertEqual(benign["uuid"], "33f1")
        self.assertEqual(benign["public_value_hex"], "a1")
        self.assertEqual(benign["response_us"], 400)
        self.assertNotIn("public_value_hex", opaque)
        raw = json.dumps(report)
        self.assertNotIn(SECRET.decode(), raw)
        self.assertNotIn(TARGET.lower(), raw.lower())

    def test_gap_and_mismatched_handle_do_not_pair_a_response(self):
        packets = [connection(1), att(1, b"\x0a\x21\x00"),
                   att(1, b"\x0b\x30", 1), att(1, b"\x0b\x31", 1),
                   att(1, b"\x0a\x21\x00"), att(1, b"\x01\x0a\x22\x00\x05", 1)]
        raw = HEADER + b"".join(record(p, f, 100 + i * 100, limit=7 if i == 2 else None)
                                for i, (p, f) in enumerate(packets))
        rows = audit(BytesIO(raw), TARGET)["connections"][0]["operations"]
        reads = [r for r in rows if r["operation"] == "Read Request"]
        self.assertEqual(len(reads), 2)
        self.assertTrue(all("response_us" not in r for r in reads))
        self.assertTrue(any(r["operation"] == "擷取缺口" for r in rows))

    def test_overlapping_requests_leave_reply_unattributed(self):
        report = audit(BytesIO(capture(
            connection(1), att(1, bytes.fromhex("0a 21 00")),
            att(1, bytes.fromhex("0a 22 00")), att(1, bytes.fromhex("0b 00"), 1),
            att(1, bytes.fromhex("0a 23 00")), att(1, bytes.fromhex("0b ff"), 1),
        )), TARGET)
        rows = report["connections"][0]["operations"]
        reads = [row for row in rows if row["operation"] == "Read Request"]
        self.assertEqual(["response_us" in row for row in reads], [False, False, True])
        replies = [row for row in rows if row["operation"] == "Read Response"]
        self.assertEqual([row["value_all_zero"] for row in replies], [True, False])
        self.assertNotIn("attribute_handle", replies[0])
        self.assertEqual(replies[1]["attribute_handle"], "0x0023")

    def test_out_of_sync_invalidates_previously_discovered_uuids(self):
        report = audit(BytesIO(capture(
            connection(1), att(1, bytes.fromhex("08 20 00 22 00 03 28")),
            att(1, bytes.fromhex("09 07 20 00 08 21 00 f1 33"), 1),
            att(1, bytes.fromhex("12 21 00 a2")), att(1, bytes.fromhex("01 12 21 00 12"), 1),
            att(1, bytes.fromhex("12 21 00 a1")), att(1, bytes.fromhex("13"), 1),
        )), TARGET)
        writes = [row for row in report["connections"][0]["operations"]
                  if row["operation"] == "Write Request"]
        self.assertEqual(writes[0]["public_value_hex"], "a2")
        self.assertNotIn("uuid", writes[1])
        self.assertNotIn("public_value_hex", writes[1])
        self.assertEqual(writes[1]["matches_public_query_byte"], "a1")

    def test_descriptor_discovery_before_gap_is_only_a_candidate(self):
        packets = [connection(1), att(1, bytes.fromhex("04 15 00 15 00")),
                   att(1, bytes.fromhex("05 01 15 00 02 29"), 1),
                   att(1, bytes.fromhex("12 16 00 10 32")),
                   att(1, bytes.fromhex("12 15 00 01 00")), att(1, b"\x13", 1)]
        raw = HEADER + b"".join(record(p, f, 100 + i * 100, limit=7 if i == 3 else None)
                                for i, (p, f) in enumerate(packets))
        rows = audit(BytesIO(raw), TARGET)["connections"][0]["operations"]
        write = next(row for row in rows if row["operation"] == "Write Request")
        self.assertNotIn("uuid", write)
        self.assertEqual(write["earlier_discovery_uuid"], "2902")
        self.assertEqual(write["cccd_bits_candidate"], 1)
