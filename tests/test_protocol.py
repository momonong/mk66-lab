import unittest

from mk66 import decode_dial_info, decode_event, decode_extended_features, decode_feature_words, decode_image_table, decode_watch_ota, notification_packets


class ProtocolTests(unittest.TestCase):
    def test_observed_watch_info(self):
        info = decode_watch_ota(bytes.fromhex("0b001d00770100f70000000000"))
        self.assertEqual(info["ic_family"], "BB2")
        self.assertFalse(info["ota_transfer_aes"])
        self.assertEqual(info["reported_mtu"], 247)
        self.assertEqual(info["signature_enforcement"], "unknown")
        self.assertEqual(info["total_flash_capacity"], "unknown")

    def test_unknown_layout_and_truncation_fail(self):
        for b in (b"", bytes.fromhex("0b00"), bytes.fromhex("0b011d00770100f700")):
            with self.assertRaises(ValueError):
                decode_watch_ota(b)

    def test_captured_text_packet(self):
        self.assertEqual([x.hex() for x in notification_packets("MK66 OK")],
                         ["c500040e004d004b003600360020004f004b", "c5fd"])

    def test_unicode_multichunk_roundtrip(self):
        message = "手錶🙂" * 25
        packets = notification_packets(message)
        content = packets[0][4:] + b"".join(x[2:] for x in packets[1:-1])
        self.assertEqual(content.decode("utf-16-be"), message)
        self.assertTrue(all(len(p) <= 20 for p in packets))
        self.assertEqual(packets[0][3], len(content))

    def test_reject_long_or_empty_notifications(self):
        for message in ("", "a" * 121):
            with self.assertRaises(ValueError):
                notification_packets(message)

    def test_image_table_count_checked(self):
        self.assertEqual(decode_image_table(bytes.fromhex("01912700200000"))["entries"][0],
                         {"image_id": "0x2791", "raw_u32_le": 8192})
        with self.assertRaises(ValueError):
            decode_image_table(bytes.fromhex("02912700200000"))

    def test_captured_button_and_unknown_event(self):
        self.assertEqual(decode_event(bytes.fromhex("d10a"))["type"], "find_phone")
        self.assertEqual(decode_event(bytes.fromhex("d199"))["type"], "unmapped")

    def test_observed_dial_info(self):
        info = decode_dial_info(bytes.fromhex("260100c91c6100f0011801001000000200000000"))
        self.assertEqual((info["width"], info["height"]), (240, 280))
        self.assertEqual(info["max_watchface_file_bytes"], 1048576)
        self.assertEqual(info["watchface_count"], 1)
        self.assertFalse(info["new_image_watchface_flag"])
        with self.assertRaises(ValueError):
            decode_dial_info(b"\x26\x01")

    def test_feature_word_order_and_size(self):
        result = decode_feature_words(bytes.fromhex("0007000006000005000004000003000002000001"))
        self.assertEqual(result["words"], {str(i): i for i in range(1, 8)})
        with self.assertRaises(ValueError):
            decode_feature_words(b"\x00")

    def test_absent_extended_flags_are_not_false(self):
        result = decode_extended_features(bytes.fromhex("00f4"))
        self.assertEqual(result["max_communication_length"], 244)
        self.assertIsNone(result["extended_words"])
        with self.assertRaises(ValueError):
            decode_extended_features(bytes(3))


if __name__ == "__main__":
    unittest.main()
