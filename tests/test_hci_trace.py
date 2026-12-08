import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "hci_trace.py"
TARGET = "02:11:22:33:44:55"
OTHER = "02:aa:bb:cc:dd:ee"
RPA = "42:06:07:08:09:10"
HEADER = b"btsnoop\0" + struct.pack(">II", 1, 1002)
SECRET = b"VALUE-PRIVATE-EXAMPLE"


def event(code, body):
    return bytes((4, code, len(body))) + body


def connection(handle, address=TARGET, *, rpa=None, v2=False):
    address_bytes = bytes.fromhex(address.replace(":", ""))[::-1]
    body = struct.pack("<BHBB", 0, handle, 0, 2 if rpa else 0) + address_bytes
    if rpa:
        rpa_bytes = bytes.fromhex(rpa.replace(":", ""))[::-1]
        body += b"\0" * 6 + rpa_bytes
    body += struct.pack("<HHHB", 24, 0, 200, 0)
    if v2:
        body += struct.pack("<BH", 0xff, 0xffff)
    subevent = 0x29 if v2 else (0x0a if rpa else 0x01)
    return event(0x3e, bytes((subevent,)) + body), 3


def disconnection(handle, reason=0x13, status=0):
    return event(0x05, struct.pack("<BHB", status, handle, reason)), 3


def classic_connection(handle):
    address = bytes.fromhex(TARGET.replace(":", ""))[::-1]
    return event(0x03, struct.pack("<BH", 0, handle) + address + b"\x01\x00"), 3


def acl(handle, fragment, pb=2):
    return struct.pack("<BHH", 2, handle | (pb << 12), len(fragment)) + fragment


def l2cap(cid, payload):
    return struct.pack("<HH", len(payload), cid) + payload


def smp(handle, payload, flags=0):
    return acl(handle, l2cap(6, payload)), flags


def att(handle, payload, flags=0):
    return acl(handle, l2cap(4, payload)), flags


def record(packet, flags, time, *, drops=0, limit=None):
    stored = packet[:limit]
    return struct.pack(">IIIIQ", len(packet), len(stored), flags, drops, time) + stored


def capture(*packets, start=0x00dcddb30f2f8000, step=100):
    return HEADER + b"".join(
        record(packet, flags, start + index * step)
        for index, (packet, flags) in enumerate(packets)
    )


def example_capture(success=False):
    handle = 0x12
    packets = [
        connection(handle),
        smp(handle, b"\x0b\x09", 1),
        smp(handle, bytes.fromhex("0103000d100101")),
        smp(handle, bytes.fromhex("020100090f0101"), 1),
    ]
    if success:
        packets.extend([
            (event(0x59, struct.pack("<BHBB", 0, handle, 1, 15)), 3),
            att(handle, b"\x12\x14\x00" + SECRET),
            att(handle, b"\x1b\x15\x00\x00\x00", 1),
        ])
    else:
        packets.extend([
            smp(handle, b"\x05\x05", 1),
            (event(0x08, struct.pack("<BHB", 0x05, handle, 0)), 3),
            att(handle, bytes.fromhex("0112140005"), 1),
        ])
    return capture(*packets, disconnection(handle))


class HciTraceTests(unittest.TestCase):
    def invoke(self, *arguments):
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, arguments)],
            capture_output=True, text=True, check=False,
        )
        return result

    def run_trace(self, left, *options, right=None, command="timeline"):
        with tempfile.TemporaryDirectory() as directory:
            left_path = Path(directory) / "private-left.log"
            left_path.write_bytes(left)
            args = [command, left_path]
            if right is not None:
                right_path = Path(directory) / "private-right.log"
                right_path.write_bytes(right)
                args.append(right_path)
            return self.invoke(*args, *options)

    def report(self, data, *options, **kwargs):
        result = self.run_trace(data, *options, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def test_namespaces_and_direction_are_distinct(self):
        report = self.report(example_capture(), "--peer", TARGET.lower())
        events = {event["event"]: event for event in report["events"]}
        self.assertEqual(events["smp.pairing_request"]["direction"], "host_to_controller")
        self.assertEqual(events["smp.pairing_response"]["direction"], "controller_to_host")
        request = events["smp.pairing_request"]["details"]
        self.assertEqual(request["io_capability"], "NoInputNoOutput")
        self.assertEqual(request["max_encryption_key_size"], 16)
        self.assertTrue(request["authentication"]["mitm"])
        self.assertTrue(request["authentication"]["secure_connections"])
        self.assertEqual(events["smp.pairing_response"]["details"]["max_encryption_key_size"], 15)
        self.assertEqual(events["smp.pairing_failed"]["details"]["reason"], "Pairing Not Supported")
        self.assertEqual(events["hci.encryption_change"]["details"]["status"], "Authentication Failure")
        self.assertIsNone(events["hci.encryption_change"]["details"]["enabled"])
        self.assertEqual(events["att.error_response"]["details"]["error"], "Insufficient Authentication")
        self.assertEqual(events["att.error_response"]["details"]["request"], "Write Request")
        self.assertEqual(events["hci.disconnection_complete"]["details"]["reason_code"], "0x13")
        self.assertEqual([event["t_us"] for event in report["events"]], list(range(0, 800, 100)))

    def test_security_request_authreq_direction_and_observation(self):
        report = self.report(example_capture())
        self.assertEqual(report["events"][1], {
            "connection": 1, "t_us": 100, "direction": "controller_to_host",
            "event": "smp.security_request",
            "details": {"authentication": {
                "bonding": True, "mitm": False, "secure_connections": True,
                "keypress": False, "ct2": False,
            }},
        })
        event_name = "smp.security_request"
        self.assertEqual(report["connections"][0]["observation"][event_name], "observed")
        cases = [
            (capture(connection(1), disconnection(1)), "not_observed"),
            (capture(connection(1)), "unknown"),
            (capture(connection(1), smp(1, b"\x0b", 1), disconnection(1)), "unknown"),
        ]
        for data, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(self.report(data)["connections"][0]["observation"][event_name], expected)

    def test_only_active_target_epochs_count(self):
        data = capture(connection(1), connection(2, OTHER),
                       smp(2, b"\x05\x08", 1), smp(1, b"\x05\x05", 1),
                       disconnection(1), smp(1, b"\x05\x08", 1),
                       connection(1, OTHER), smp(1, b"\x05\x08", 1),
                       connection(3), att(3, b"\x0a\x01\x00"), disconnection(3))
        report = self.report(data, "--peer", TARGET)
        self.assertEqual([item["id"] for item in report["connections"]], [1, 2])
        failed = [item for item in report["events"] if "pairing_failed" in item["event"]]
        self.assertEqual([(item["connection"], item["details"]["reason_code"]) for item in failed], [(1, "0x05")])
        self.assertEqual(report["connections"][1]["observation"]["smp.pairing_failed"], "not_observed")
        ambiguous = self.run_trace(data)
        self.assertEqual(ambiguous.returncode, 2)
        self.assertEqual(ambiguous.stdout, "")
        self.assertIn("多個 peer", ambiguous.stderr)
        self.assertNotIn(OTHER, ambiguous.stderr)

    def test_reused_handle_does_not_continue_prior_link(self):
        pdu = l2cap(6, bytes.fromhex("0103000d100101"))
        data = capture(connection(1), (acl(1, pdu[:6]), 0), connection(1, OTHER),
                       (acl(1, pdu[6:], 1), 0), smp(1, b"\x05\x08", 1), disconnection(1))
        left = self.report(data, "--peer", TARGET)
        right = self.report(data, "--peer", OTHER)
        self.assertEqual(left["connections"][0]["observation"]["smp.pairing_request"], "unknown")
        self.assertEqual(left["connections"][0]["gaps"], ["handle_reused"])
        self.assertEqual([item["event"] for item in left["events"]], ["hci.connection_complete"])
        self.assertEqual(right["connections"][0]["gaps"], ["orphan_continuation"])
        self.assertEqual(right["connections"][0]["observation"]["smp.pairing_request"], "unknown")

    def test_fragments_are_independent_by_direction(self):
        request = l2cap(6, bytes.fromhex("0103000d100101"))
        response = l2cap(6, bytes.fromhex("020100090f0101"))
        data = capture(connection(1),
                       (acl(1, request[:3], 0), 0), (acl(1, response[:8]), 1),
                       (acl(1, request[3:], 1), 0), (acl(1, response[8:], 1), 1),
                       (acl(1, l2cap(4, b"\x0b" + SECRET), 3), 1), disconnection(1))
        report = self.report(data)
        self.assertEqual([(item["event"], item["t_us"]) for item in report["events"]], [
            ("hci.connection_complete", 0), ("smp.pairing_request", 300),
            ("smp.pairing_response", 400), ("att.operation", 500),
            ("hci.disconnection_complete", 600),
        ])
        self.assertEqual(report["connections"][0]["gaps"], [])

    def test_enhanced_events_select_by_peer_rpa_and_keep_identity_epochs(self):
        data = capture(connection(7, rpa=RPA), disconnection(7),
                       connection(8, rpa="43:06:07:08:09:10", v2=True),
                       att(8, b"\x0a\x24\x00"), disconnection(8))
        report = self.report(data, "--peer", RPA)
        self.assertEqual([item["id"] for item in report["connections"]], [1, 2])
        self.assertNotIn(RPA, json.dumps(report))
        self.assertNotIn(TARGET, json.dumps(report))

    def test_truncated_acl_invalidates_fragments_without_losing_link_identity(self):
        pdu = l2cap(6, bytes.fromhex("0103000d100101"))
        data = capture(connection(1), (acl(1, pdu[:6]), 0)) + b"".join([
            record(acl(1, pdu[6:], 1), 0, 0x00dcddb30f2f8000 + 200, limit=5),
            record(*smp(1, b"\x05\x08", 1), 0x00dcddb30f2f8000 + 300),
            record(*disconnection(1), 0x00dcddb30f2f8000 + 400),
        ])
        report = self.report(data)
        link = report["connections"][0]
        self.assertEqual(link["gaps"], ["truncated_acl"])
        self.assertEqual(link["observation"]["smp.pairing_request"], "unknown")
        self.assertEqual(link["observation"]["smp.pairing_failed"], "observed")
        self.assertEqual(link["observation"]["hci.disconnection_complete"], "observed")

    def test_drop_counter_change_prevents_stale_handle_attribution(self):
        t0 = 0x00dcddb30f2f8000
        data = capture(connection(1)) + b"".join([
            record(*smp(1, b"\x05\x05", 1), t0 + 100, drops=2),
            record(*connection(1, OTHER), t0 + 200, drops=2),
            record(*disconnection(1), t0 + 300, drops=2),
        ])
        report = self.report(data, "--peer", TARGET)
        self.assertEqual(report["capture"]["gaps"]["writer_drops"], 1)
        self.assertEqual(report["connections"][0]["observation"]["smp.pairing_failed"], "unknown")
        self.assertEqual([item["event"] for item in report["events"]], ["hci.connection_complete"])

    def test_short_record_at_eof_marks_capture_and_open_link(self):
        data = capture(connection(1)) + b"\0" * 12
        report = self.report(data)
        self.assertEqual(report["capture"]["file_end"], "incomplete")
        self.assertEqual(report["capture"]["gaps"]["truncated_record"], 1)
        self.assertEqual(report["connections"][0]["observation"]["hci.disconnection_complete"], "unknown")

    def test_fragment_unfinished_on_disconnect_remains_unknown(self):
        data = capture(connection(1), (acl(1, l2cap(6, b"\x05\x05")[:-1]), 0), disconnection(1))
        report = self.report(data)
        self.assertIn("incomplete_l2cap", report["connections"][0]["gaps"])
        self.assertEqual(report["connections"][0]["observation"]["smp.pairing_failed"], "unknown")

    def test_successful_reset_clears_mapping(self):
        reset = event(0x0e, b"\x01\x03\x0c\x00"), 3
        data = capture(connection(1), reset, smp(1, b"\x05\x05", 1), disconnection(1))
        report = self.report(data, "--peer", TARGET)
        self.assertEqual(report["connections"][0]["gaps"], ["controller_reset"])
        self.assertEqual([item["event"] for item in report["events"]], ["hci.connection_complete"])

    def test_truncated_event_that_could_be_new_link_clears_mapping(self):
        t0 = 0x00dcddb30f2f8000
        data = capture(connection(1)) + b"".join([
            record(*connection(1, OTHER), t0 + 100, limit=5),
            record(*smp(1, b"\x05\x08", 1), t0 + 200),
        ])
        report = self.report(data, "--peer", TARGET)
        self.assertEqual(report["connections"][0]["gaps"], ["truncated_hci_event"])
        self.assertEqual([item["event"] for item in report["events"]], ["hci.connection_complete"])

    def test_malformed_lifecycle_meta_cannot_preserve_handle_attribution(self):
        for invalid in ((event(0x3e, b""), 3), (event(0x0e, b"\x01"), 3)):
            with self.subTest(invalid=invalid):
                data = capture(connection(1), invalid, smp(1, b"\x05\x08", 1))
                report = self.report(data, "--peer", TARGET)
                self.assertEqual(report["connections"][0]["gaps"], ["invalid_hci_event"])
                self.assertEqual([item["event"] for item in report["events"]], ["hci.connection_complete"])

    def test_unattributable_malformed_ltk_event_marks_absence_unknown(self):
        data = capture(connection(1), (event(0x3e, b"\x05"), 3), disconnection(1))
        observation = self.report(data)["connections"][0]["observation"]
        self.assertEqual(observation["hci.le_ltk_request"], "unknown")
        self.assertEqual(observation["hci.disconnection_complete"], "observed")

    def test_output_allowlist_omits_sensitive_data_and_identifiers(self):
        data = capture(connection(1),
                       smp(1, b"\x03" + b"A" * 16),
                       smp(1, b"\x06" + b"B" * 16, 1),
                       smp(1, b"\x08" + b"C" * 16),
                       (event(0x3e, b"\x05\x01\x00" + b"DEADBEEF" + b"ED"), 3),
                       att(1, b"\x12\x36\x51" + SECRET),
                       att(1, b"\x1b\x37\x51" + b"D" * 14, 1),
                       att(1, b"\x01\x12\x38\x51\x85", 1), disconnection(1))
        result = self.run_trace(data, "--peer", TARGET)
        self.assertEqual(result.returncode, 0, result.stderr)
        for private in (TARGET, TARGET.lower().replace(":", ""), "private-left.log", SECRET.decode(),
                        SECRET.hex(), "AAAAAAAA", "BBBBBBBB", "CCCCCCCC", "DEADBEEF", "0x85"):
            self.assertNotIn(private, result.stdout)
            self.assertNotIn(private, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual([item["event"] for item in report["events"]], [
            "hci.connection_complete", "hci.le_ltk_request",
            "att.operation", "att.operation", "att.error_response", "hci.disconnection_complete",
        ])
        self.assertEqual(report["events"][1]["details"], {})
        self.assertEqual(report["events"][2]["details"], {
            "operation": "Write Request", "attribute_handle": "0x5136",
            "pdu_length": 3 + len(SECRET), "value_length": len(SECRET),
        })
        self.assertEqual(report["events"][3]["details"], {
            "operation": "Handle Value Notification", "attribute_handle": "0x5137",
            "pdu_length": 17, "value_length": 14,
        })
        self.assertEqual(report["events"][4]["details"]["error"], "Application Error")
        self.assertEqual(report["events"][4]["details"]["attribute_handle"], "0x5138")
        self.assertEqual(report["events"][4]["details"]["pdu_length"], 5)
        self.assertNotIn("value_length", report["events"][4]["details"])

    def test_att_fragment_retains_attribute_header_and_counts_value_bytes(self):
        pdu = l2cap(4, b"\x17\xe9\x9d\x20\x00" + SECRET)
        data = capture(connection(1), (acl(1, pdu[:6], 0), 1),
                       (acl(1, pdu[6:12], 1), 1), (acl(1, pdu[12:], 1), 1), disconnection(1))
        report = self.report(data)
        self.assertEqual(report["events"][1]["details"], {
            "operation": "Prepare Write Response", "attribute_handle": "0x9de9",
            "pdu_length": 5 + len(SECRET), "value_length": len(SECRET),
        })
        self.assertNotIn(SECRET.decode(), json.dumps(report))

    def test_incomplete_link_preserves_unknown_versus_closed_scope(self):
        incomplete = self.report(capture(connection(1), att(1, b"\x0a\x24\x00")))
        closed = self.report(capture(connection(1), att(1, b"\x0a\x24\x00"), disconnection(1)))
        for report, expected in ((incomplete, "unknown"), (closed, "not_observed")):
            observation = report["connections"][0]["observation"]
            self.assertEqual(observation["att.operation"], "observed")
            self.assertEqual(observation["smp.pairing_failed"], expected)

    def test_diff_compares_independent_targets_and_preserves_order_caveat(self):
        right = capture(connection(2, OTHER), att(2, b"\x0a\x24\x00"))
        report = self.report(example_capture(), "--left-peer", TARGET, "--right-peer", OTHER,
                             right=right, command="diff")
        pair = report["connections"][0]
        self.assertFalse(pair["sequence_equal"])
        self.assertEqual(pair["observation"]["smp.pairing_failed"], {"left": "observed", "right": "unknown"})
        self.assertEqual(pair["observation"]["att.operation"], {"left": "not_observed", "right": "observed"})
        self.assertTrue(any(item["event"] == "smp.pairing_failed" and item["right_count"] == 0
                            for item in pair["differences"]))
        data = capture(connection(1), att(1, b"\x0a\x00\x00"), att(1, b"\x0b"), disconnection(1))
        reordered = capture(connection(2, OTHER), att(2, b"\x0b"), att(2, b"\x0a\x00\x00"), disconnection(2))
        pair = self.report(data, right=reordered, command="diff")["connections"][0]
        self.assertFalse(pair["sequence_equal"])
        self.assertEqual(pair["differences"], [])

    def test_diff_reports_transport_and_unmatched_connection(self):
        left = capture(connection(1), disconnection(1), connection(2), disconnection(2))
        right = capture(classic_connection(1), disconnection(1))
        pairs = self.report(left, right=right, command="diff")["connections"]
        self.assertFalse(pairs[0]["sequence_equal"])
        self.assertEqual(pairs[0]["left_transport"], "LE")
        self.assertEqual(pairs[0]["right_transport"], "BR/EDR")
        self.assertIsNone(pairs[1]["right_id"])
        self.assertIsNone(pairs[1]["sequence_equal"])
        self.assertEqual(pairs[1]["observation"]["hci.disconnection_complete"]["right"], "unknown")

    def test_diff_ignores_attribute_renumbering_but_keeps_value_lengths(self):
        left = capture(connection(1), att(1, b"\x12\x34\x12a"),
                       att(1, b"\x01\x12\x34\x12\x05", 1), disconnection(1))
        right = capture(connection(1), att(1, b"\x12\x78\x56b"),
                        att(1, b"\x01\x12\x78\x56\x05", 1), disconnection(1))
        pair = self.report(left, right=right, command="diff")["connections"][0]
        self.assertTrue(pair["sequence_equal"])
        self.assertEqual(pair["differences"], [])
        changed_size = capture(connection(1), att(1, b"\x12\x78\x56bb"),
                               att(1, b"\x01\x12\x78\x56\x05", 1), disconnection(1))
        pair = self.report(left, right=changed_size, command="diff")["connections"][0]
        self.assertFalse(pair["sequence_equal"])
        self.assertEqual({item["details"]["value_length"] for item in pair["differences"]}, {1, 2})
        self.assertTrue(all("attribute_handle" not in item["details"] for item in pair["differences"]))

    def test_file_order_survives_clock_regressions(self):
        data = capture(connection(1), smp(1, b"\x05\x08", 1), disconnection(1), step=-100)
        report = self.report(data, command="replay")
        self.assertEqual([item["t_us"] for item in report["events"]], [0, -100, -200])
        self.assertEqual(report["capture"]["timestamp_regressions"], 2)

    def test_replay_uses_same_capture_sequence_without_sending_packets(self):
        data = example_capture(success=True)
        report = self.report(data, command="replay")
        self.assertEqual(report, self.report(data))
        encrypted = report["events"][4]
        self.assertEqual(encrypted["event"], "hci.encryption_change")
        self.assertIs(encrypted["details"]["enabled"], True)
        self.assertEqual(encrypted["details"]["key_size"], 15)

    def test_errors_do_not_repeat_selector_or_path(self):
        reader = self.run_trace(HEADER[:10], "--peer", TARGET)
        self.assertEqual(reader.returncode, 2)
        self.assertIn("btsnoop", reader.stderr)
        missing = self.run_trace(capture(connection(1, OTHER)), "--peer", TARGET)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("無法確認目標", missing.stderr)
        orphan = self.run_trace(capture(smp(1, b"\x05\x05", 1)), "--peer", TARGET)
        self.assertEqual(orphan.returncode, 2)
        unsupported = self.run_trace(b"btsnoop\0" + struct.pack(">II", 1, 1001))
        self.assertEqual(unsupported.returncode, 2)
        self.assertIn("H4", unsupported.stderr)
        invalid = self.run_trace(capture(connection(1)), "--peer", SECRET.decode())
        self.assertEqual(invalid.returncode, 2)
        for result in (reader, missing, orphan, unsupported, invalid):
            self.assertEqual(result.stdout, "")
            self.assertNotIn(SECRET.decode(), result.stderr)
            self.assertNotIn(TARGET, result.stderr)
            self.assertNotIn("private-left.log", result.stderr)


if __name__ == "__main__":
    unittest.main()
