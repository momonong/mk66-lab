"""Offline MK66 packet inspection. This module never writes to a device."""

import argparse
import json
import struct

# Verified against GloryFit 4.0.12 FragmentSmartPlay.isSupportFunction.
# These advertise settings/protocol features, not physical sensor validation.
FEATURE_BITS = {
    "raise_wrist_setting": (1, 64), "do_not_disturb_setting": (1, 8),
    "event_reminder_setting": (1, 262144), "continuous_hr_setting": (2, 16384),
    "online_watchface_setting": (3, 256), "temperature_setting": (5, 8),
    "oxygen_setting": (5, 64), "contacts_flag": (5, 8192),
    "wrist_detection_setting": (5, 65536), "mood_setting": (6, 32),
    "drink_water_setting": (5, 524288), "wash_hands_setting": (6, 4),
    "timezone_setting": (6, 16), "bluetooth_call_setting": (6, 262144),
    "sms_reply_setting": (6, 512), "sos_contacts_setting": (7, 2),
    "blood_pressure_setting": (4, 4096),
}


def decode_watch_ota(data: bytes, protocol: int = 0x14) -> dict:
    """Decode observed Watch/v0 fields, following GloryFit's Realtek parser.

    OTA transfer encryption is separate from firmware signature verification.
    The remaining bytes are retained without inventing a meaning for them.
    """
    if protocol != 0x14 or len(data) < 9:
        raise ValueError("Expected protocol 0x0014 and at least 9 bytes")
    spec = data[1] & 15
    if spec != 0:
        raise ValueError("Only the observed Watch spec version 0 is validated")
    flags = data[2]
    return {
        "protocol": "0x0014 (Watch)",
        "ic_type": data[0],
        "ic_family": "BB2" if data[0] == 11 else "unmapped",
        "exact_part_number": None,
        "spec_version": spec,
        "buffer_check": bool(flags & 1),
        "ota_transfer_aes": bool(flags & 2),
        "aes_mode_if_enabled": (flags >> 2) & 1,
        "multi_image_flag": bool(flags & 8),
        "normal_le_ota": bool(flags & 16),
        "nand_flash_flag": bool(flags & 32),
        "compression_flag": bool(flags & 64),
        "long_image_versions": bool(flags & 128),
        "ota_temp_units_4k": int.from_bytes(data[4:6], "little"),
        "normal_bank_indicator": data[6],
        "reported_mtu": int.from_bytes(data[7:9], "little"),
        "uninterpreted_tail_hex": data[9:].hex(),
        "signature_enforcement": "unknown",
        "total_flash_capacity": "unknown",
    }


def decode_image_table(data: bytes, *, active_prefix: bool = False) -> dict:
    """Parse observed 16-bit image IDs and 32-bit values without naming images.

    FFE0 starts with active/inactive selector then a count. FFF4 starts with
    a count. Preserve raw u32 values: version formatting is image-specific.
    """
    prefix = 1 if active_prefix else 0
    if len(data) <= prefix:
        raise ValueError("Missing record count")
    count = data[prefix]
    if len(data) != prefix + 1 + 6 * count:
        raise ValueError("Image table length does not match record count")
    entries = []
    for i in range(count):
        image_id, value = struct.unpack_from("<HI", data, prefix + 1 + i * 6)
        entries.append({"image_id": f"0x{image_id:04x}", "raw_u32_le": value})
    return {"selector": data[0] if active_prefix else None, "entries": entries}


def notification_packets(text: str, kind: int = 4) -> list[bytes]:
    """Encode GloryFit UTF-16BE notification chunks (20-byte ATT payload).

    Reject overlong messages instead of silently truncating a code point.
    Only generic-app notifications are supported by this experimental encoder.
    """
    if kind != 4:
        raise ValueError("Only generic-app notifications are enabled")
    payload = text.encode("utf-16-be")
    if not payload or len(payload) > 240:
        raise ValueError("Notification must contain 1..240 UTF-16BE bytes")
    chunks = []
    offset = 0
    while offset < len(payload):
        header = bytes([0xC5, len(chunks)])
        if not chunks:
            header += bytes([kind, len(payload)])
        part = payload[offset:offset + 20 - len(header)]
        chunks.append(header + part)
        offset += len(part)
    return chunks + [bytes.fromhex("c5fd")]


def decode_event(data: bytes) -> dict:
    if data[:1] == b"\xa1" and len(data) > 1:
        return {"type": "firmware", "value": data[1:].decode("ascii")}
    if data[:1] == b"\xa2" and len(data) >= 2:
        return {"type": "battery", "percent": data[1]}
    if data == bytes.fromhex("d10a"):
        return {"type": "find_phone", "verified_on_mk66": True}
    if data == bytes.fromhex("ab00"):
        return {"type": "vibration_reply", "physical_effect": "requires observation"}
    return {"type": "unmapped", "hex": data.hex()}


def decode_dial_info(data: bytes) -> dict:
    """Decode the 26 01 response using GloryFit OnlineDialUtil offsets."""
    if len(data) < 15 or data[:2] != b"\x26\x01":
        raise ValueError("Expected a complete 26 01 dial configuration response")
    return {
        "dial_id": int.from_bytes(data[2:6], "big", signed=True),
        "width": int.from_bytes(data[6:8], "big"),
        "height": int.from_bytes(data[8:10], "big"),
        "screen_type_code": data[10],
        "max_watchface_file_bytes": int.from_bytes(data[11:15], "big"),
        "compatibility_level": data[15] if len(data) > 15 else 0,
        "watchface_count": data[16] if len(data) > 16 and data[16] else 1,
        "corner_code": data[17] if len(data) > 17 else 0,
        "new_image_watchface_flag": bool(data[18]) if len(data) > 18 else False,
        "note": "File size limit is not total flash; false new-image flag does not rule out legacy custom dials.",
    }


def decode_feature_words(data: bytes) -> dict:
    """Read 33F1: six 24-bit words in reverse order, then a 16-bit word."""
    if len(data) != 20:
        raise ValueError("Expected the 20-byte feature characteristic")
    words = {str(i + 1): int.from_bytes(data[17 - 3*i:20 - 3*i], "big") for i in range(6)}
    words["7"] = int.from_bytes(data[:2], "big")
    flags = {name: bool(words[str(word)] & bit) for name, (word, bit) in FEATURE_BITS.items()}
    return {"words": words, "declared_settings": flags,
            "meaning": "Verified app setting gates; declarations are not functional or sensor tests."}


def decode_extended_features(data: bytes) -> dict:
    """34F1 may contain only a maximum transfer length, or extended flags."""
    if len(data) not in (2, 20):
        raise ValueError("Expected 2 or 20 bytes for 34F1")
    words = None
    if len(data) == 20:
        words = {str(i + 8): int.from_bytes(data[17 - 3*i:20 - 3*i], "big") for i in range(6)}
    return {"max_communication_length": int.from_bytes(data[:2], "big"),
            "extended_words": words, "note": "Absent extended words are unknown, not zero flags."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["ota-info", "image-versions", "image-sizes", "dial-info", "feature-words", "extended-features", "event", "encode-text"])
    parser.add_argument("value", help="Hex bytes, or text for encode-text")
    args = parser.parse_args()
    try:
        if args.operation == "encode-text":
            result = {"packets": [x.hex() for x in notification_packets(args.value)], "sent": False}
        else:
            data = bytes.fromhex(args.value.replace("-", ""))
            operations = {"ota-info": decode_watch_ota, "event": decode_event,
                          "dial-info": decode_dial_info, "feature-words": decode_feature_words,
                          "extended-features": decode_extended_features,
                          "image-versions": lambda b: decode_image_table(b, active_prefix=True),
                          "image-sizes": decode_image_table}
            result = operations[args.operation](data)
    except (ValueError, UnicodeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
