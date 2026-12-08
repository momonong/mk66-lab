#!/usr/bin/env python3
"""離線讀取 Android H4 btsnoop，輸出經過去識別化的連線事件。"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
import re
import struct
import sys
from typing import BinaryIO


FILE_HEADER = struct.Struct(">8sII")
RECORD_HEADER = struct.Struct(">IIIIQ")
MAX_H4_PACKET = 5 + 0xffff
IO_CAPABILITIES = ("DisplayOnly", "DisplayYesNo", "KeyboardOnly", "NoInputNoOutput", "KeyboardDisplay")
SMP_FAILURES = {
    0x01: "Passkey Entry Failed",
    0x02: "OOB Not Available",
    0x03: "Authentication Requirements",
    0x04: "Confirm Value Failed",
    0x05: "Pairing Not Supported",
    0x06: "Encryption Key Size",
    0x07: "Command Not Supported",
    0x08: "Unspecified Reason",
    0x09: "Repeated Attempts",
    0x0a: "Invalid Parameters",
    0x0b: "DHKey Check Failed",
    0x0c: "Numeric Comparison Failed",
    0x0d: "BR/EDR Pairing In Progress",
    0x0e: "Cross-Transport Key Derivation Not Allowed",
    0x0f: "Key Rejected",
}
HCI_STATUSES = {
    0x00: "Success",
    0x05: "Authentication Failure",
    0x06: "PIN or Key Missing",
    0x08: "Connection Timeout",
    0x0c: "Command Disallowed",
    0x13: "Remote User Terminated Connection",
    0x16: "Connection Terminated by Local Host",
    0x18: "Pairing Not Allowed",
    0x22: "LMP Response Timeout / LL Response Timeout",
    0x3d: "Connection Terminated due to MIC Failure",
}
ATT_ERRORS = {
    0x01: "Invalid Handle",
    0x02: "Read Not Permitted",
    0x03: "Write Not Permitted",
    0x04: "Invalid PDU",
    0x05: "Insufficient Authentication",
    0x06: "Request Not Supported",
    0x07: "Invalid Offset",
    0x08: "Insufficient Authorization",
    0x09: "Prepare Queue Full",
    0x0a: "Attribute Not Found",
    0x0b: "Attribute Not Long",
    0x0c: "Insufficient Encryption Key Size",
    0x0d: "Invalid Attribute Value Length",
    0x0e: "Unlikely Error",
    0x0f: "Insufficient Encryption",
    0x10: "Unsupported Group Type",
    0x11: "Insufficient Resources",
    0x12: "Database Out Of Sync",
    0x13: "Value Not Allowed",
}
# 只辨識標準 opcode，最小長度包含 opcode 本身。
ATT_OPERATIONS = {
    0x02: ("Exchange MTU Request", 3),
    0x03: ("Exchange MTU Response", 3),
    0x04: ("Find Information Request", 5),
    0x05: ("Find Information Response", 6),
    0x06: ("Find By Type Value Request", 7),
    0x07: ("Find By Type Value Response", 5),
    0x08: ("Read By Type Request", 7),
    0x09: ("Read By Type Response", 4),
    0x0a: ("Read Request", 3),
    0x0b: ("Read Response", 1),
    0x0c: ("Read Blob Request", 5),
    0x0d: ("Read Blob Response", 1),
    0x0e: ("Read Multiple Request", 5),
    0x0f: ("Read Multiple Response", 1),
    0x10: ("Read By Group Type Request", 7),
    0x11: ("Read By Group Type Response", 6),
    0x12: ("Write Request", 3),
    0x13: ("Write Response", 1),
    0x16: ("Prepare Write Request", 5),
    0x17: ("Prepare Write Response", 5),
    0x18: ("Execute Write Request", 2),
    0x19: ("Execute Write Response", 1),
    0x1b: ("Handle Value Notification", 3),
    0x1d: ("Handle Value Indication", 3),
    0x1e: ("Handle Value Confirmation", 1),
    0x20: ("Read Multiple Variable Request", 5),
    0x21: ("Read Multiple Variable Response", 3),
    0x23: ("Multiple Handle Value Notification", 5),
    0x52: ("Write Command", 3),
    0xd2: ("Signed Write Command", 15),
}
ATT_SINGLE_ATTRIBUTE = {0x0a, 0x0c, 0x12, 0x16, 0x17, 0x1b, 0x1d, 0x52, 0xd2}
# 只為具有單一連續 value 欄位的 PDU 計算長度。Signed Write 額外扣除簽章。
ATT_VALUE_OVERHEAD = {
    0x0b: 1, 0x0d: 1, 0x12: 3, 0x16: 5, 0x17: 5, 0x1b: 3, 0x1d: 3, 0x52: 3, 0xd2: 15,
}
SMP_PUBLIC_FIELDS = {0x01: 7, 0x02: 7, 0x05: 2, 0x0b: 2}
HCI_LINK_EVENTS = {
    0x05: ("hci.disconnection_complete", 4),
    0x06: ("hci.authentication_complete", 3),
    0x08: ("hci.encryption_change", 4),
    0x30: ("hci.encryption_key_refresh", 3),
    0x59: ("hci.encryption_change", 5),
}
OBSERVATIONS = (
    "smp.security_request", "smp.pairing_request", "smp.pairing_response", "smp.pairing_failed",
    "hci.authentication_complete", "hci.encryption_change", "hci.encryption_key_refresh",
    "hci.le_ltk_request", "hci.disconnection_complete", "att.operation", "att.error_response",
)
DIRECTIONS = ("host_to_controller", "controller_to_host")


class TraceError(ValueError):
    """診斷文字不得帶入輸入檔名、位址或封包內容。"""


def le16(data, offset=0):
    return int.from_bytes(data[offset:offset + 2], "little")


def attribute_handle(data, offset):
    handle = le16(data, offset)
    return f"0x{handle:04x}" if handle else None


def code(value):
    return f"0x{value:02x}"


def status_details(value):
    # 未列名稱的 HCI 標準狀態仍保留狀態碼，廠商／保留區間不輸出原值。
    return {
        "status_code": code(value) if value <= 0x48 else None,
        "status": HCI_STATUSES.get(value),
    }


def authentication_fields(flags):
    return {
        "bonding": bool(flags & 3) if (flags & 3) in (0, 1) else None,
        "mitm": bool(flags & 4),
        "secure_connections": bool(flags & 8),
        "keypress": bool(flags & 0x10),
        "ct2": bool(flags & 0x20),
    }


def pairing_fields(data):
    capability, oob, flags, key_size, initiator, responder = data[1:7]
    return {
        "io_capability": IO_CAPABILITIES[capability] if capability < len(IO_CAPABILITIES) else None,
        "oob_data_available": bool(oob) if oob in (0, 1) else None,
        "authentication": authentication_fields(flags),
        "max_encryption_key_size": key_size if 7 <= key_size <= 16 else None,
        "initiator_key_distribution": initiator & 0x0f,
        "responder_key_distribution": responder & 0x0f,
    }


@dataclass
class Fragment:
    size: int = 0
    prefix: bytes = b""

    def add(self, data):
        # 逐層只保留辨識事件所需的欄位。ATT 值、簽章與 SMP 金鑰材料不進入分段緩衝區。
        self.size += len(data)
        header_bytes = max(0, 4 - len(self.prefix))
        self.prefix += data[:header_bytes]
        expected = self.expected
        if expected is None or expected == 4:
            return
        cid = le16(self.prefix, 2)
        if cid not in (4, 6, 7):
            return
        opcode_bytes = 1 if len(self.prefix) == 4 else 0
        self.prefix += data[header_bytes:header_bytes + opcode_bytes]
        if len(self.prefix) == 4:
            return
        opcode = self.prefix[4]
        if cid != 4:
            retained = SMP_PUBLIC_FIELDS.get(opcode, 1)
        elif opcode == 0x01:
            retained = 5
        else:
            retained = 3 if opcode in ATT_SINGLE_ATTRIBUTE else 1
        extra = max(0, min(expected, 4 + retained) - len(self.prefix))
        start = header_bytes + opcode_bytes
        self.prefix += data[start:start + extra]

    @property
    def expected(self):
        if len(self.prefix) >= 4:
            return le16(self.prefix) + 4
        return None


@dataclass
class Link:
    index: int
    transport: str
    identity: tuple[int, bytes]
    alias: bytes | None
    closed: bool = False
    gaps: set[str] = field(default_factory=set)
    fragments: dict[int, Fragment] = field(default_factory=dict)
    seen: set[str] = field(default_factory=set)

    def close_fragments(self):
        if self.fragments:
            self.gaps.add("incomplete_l2cap")
            self.fragments.clear()

    def summary(self, index):
        absent = "not_observed" if self.closed and not self.gaps else "unknown"
        return {
            "id": index,
            "transport": self.transport,
            "closed": self.closed,
            "gaps": sorted(self.gaps),
            "observation": {kind: "observed" if kind in self.seen else absent for kind in OBSERVATIONS},
        }


class Capture:
    def __init__(self):
        self.active: dict[int, Link] = {}
        self.links: list[Link] = []
        self.events = []
        self.gaps = Counter()
        self.complete = True
        self.timestamp = 0
        self.timestamp_regressions = 0

    def mark(self, reason, link=None):
        self.gaps[reason] += 1
        if link is not None:
            link.gaps.add(reason)

    def mark_active(self, reason):
        self.mark(reason)
        for link in self.active.values():
            link.gaps.add(reason)

    def lose_links(self, reason):
        # 可能缺漏連線生命週期事件。需等下一筆成功連線才能重建歸屬。
        self.mark_active(reason)
        for link in self.active.values():
            link.fragments.clear()
        self.active.clear()

    def emit(self, link, direction, kind, details):
        link.seen.add(kind)
        self.events.append((link.index, self.timestamp, DIRECTIONS[direction], kind, details))

    def connect(self, handle, transport, address_type, address, alias=None):
        if handle > 0x0eff or not any(address) or address_type not in (0, 1, 2, 3):
            self.lose_links("invalid_connection_identity")
            return
        previous = self.active.get(handle)
        if previous is not None:
            self.mark("handle_reused", previous)
            previous.fragments.clear()
        # Public / Random Identity 與同類型的位址共用群組。
        link = Link(len(self.links), transport, (address_type & 1, address), alias)
        self.active[handle] = link
        self.links.append(link)
        self.emit(link, 1, "hci.connection_complete", {})

    def read_event(self, data):
        event_code = data[1]
        body = data[3:]
        if event_code == 0x3e:
            if not body:
                self.lose_links("invalid_hci_event")
                return
            subevent, body = body[0], body[1:]
            size = {0x01: 18, 0x0a: 30, 0x29: 33}.get(subevent)
            if size is not None:
                if len(body) != size:
                    self.lose_links("invalid_connection_event")
                elif body[0] == 0:
                    rpa = body[17:23]
                    alias = rpa if subevent != 0x01 and any(rpa) else None
                    self.connect(le16(body, 1), "LE", body[4], body[5:11], alias)
            elif subevent == 0x05:
                if len(body) < 2:
                    self.mark_active("invalid_hci_event")
                else:
                    link = self.active.get(le16(body))
                    if link is not None and len(body) == 12 and link.transport == "LE":
                        self.emit(link, 1, "hci.le_ltk_request", {})
                    elif link is not None:
                        self.mark("invalid_hci_event", link)
            return
        if event_code == 0x03:
            if len(body) != 11:
                self.lose_links("invalid_connection_event")
            elif body[0] == 0 and body[9] == 1:
                self.connect(le16(body, 1), "BR/EDR", 0, body[3:9])
            return
        if event_code == 0x10:
            self.lose_links("controller_hardware_error")
            return
        if event_code == 0x0e:
            if len(body) < 3:
                self.lose_links("invalid_hci_event")
            elif le16(body, 1) == 0x0c03 and (len(body) != 4 or body[3] == 0):
                self.lose_links("controller_reset")
            return

        layout = HCI_LINK_EVENTS.get(event_code)
        if layout is None:
            return
        kind, size = layout
        if len(body) != size:
            self.lose_links("invalid_hci_event")
            return
        handle = le16(body, 1)
        link = self.active.get(handle)
        if link is None:
            return
        ok = body[0] == 0
        details = status_details(body[0])
        if event_code == 0x05:
            details["reason_code"] = code(body[3]) if ok and body[3] <= 0x48 else None
            details["reason"] = HCI_STATUSES.get(body[3]) if ok else None
            if ok:
                link.closed = True
                link.close_fragments()
                del self.active[handle]
        elif event_code in (0x08, 0x59):
            details["enabled"] = bool(body[3]) if ok and body[3] in (0, 1, 2) else None
            details["key_size"] = body[4] if event_code == 0x59 and ok and 7 <= body[4] <= 16 else None
        self.emit(link, 1, kind, details)

    def read_smp(self, link, direction, payload, size):
        opcode = payload[0]
        if opcode in SMP_PUBLIC_FIELDS and size != SMP_PUBLIC_FIELDS[opcode]:
            self.mark("invalid_smp", link)
            return
        if opcode in (0x01, 0x02):
            kind = "smp.pairing_request" if opcode == 0x01 else "smp.pairing_response"
            self.emit(link, direction, kind, pairing_fields(payload))
        elif opcode == 0x05:
            reason = SMP_FAILURES.get(payload[1])
            self.emit(link, direction, "smp.pairing_failed", {
                "reason_code": code(payload[1]) if reason is not None else None,
                "reason": reason,
            })
        elif opcode == 0x0b:
            if link.transport == "LE":
                self.emit(link, direction, "smp.security_request", {
                    "authentication": authentication_fields(payload[1]),
                })
            else:
                self.mark("invalid_smp", link)

    def read_att(self, link, direction, payload, size):
        opcode = payload[0]
        if opcode == 0x01:
            if size != 5:
                self.mark("invalid_att", link)
                return
            request = ATT_OPERATIONS.get(payload[1])
            error = payload[4]
            name = ATT_ERRORS.get(error)
            if 0x80 <= error <= 0x9f:
                name = "Application Error"
            elif error >= 0xe0:
                name = "Common Profile / Service Error"
            self.emit(link, direction, "att.error_response", {
                "request": request[0] if request else None,
                "error_code": code(error) if error in ATT_ERRORS else None,
                "error": name,
                "attribute_handle": attribute_handle(payload, 2),
                "pdu_length": size,
            })
        elif opcode in ATT_OPERATIONS:
            operation, minimum = ATT_OPERATIONS[opcode]
            if size < minimum:
                self.mark("invalid_att", link)
            else:
                details = {"operation": operation, "pdu_length": size}
                if opcode in ATT_SINGLE_ATTRIBUTE:
                    details["attribute_handle"] = attribute_handle(payload, 1)
                if opcode in ATT_VALUE_OVERHEAD:
                    details["value_length"] = size - ATT_VALUE_OVERHEAD[opcode]
                self.emit(link, direction, "att.operation", details)

    def acl_gap(self, data, direction, reason):
        if len(data) < 3:
            self.mark_active(reason)
            for link in self.active.values():
                link.fragments.pop(direction, None)
            return
        handle = le16(data, 1) & 0x0fff
        link = self.active.get(handle)
        self.mark(reason, link)
        if link is not None:
            link.fragments.pop(direction, None)

    def new_fragment(self, link, direction):
        return Fragment()

    def complete_att(self, link, direction, fragment):
        self.read_att(link, direction, fragment.prefix[4:], fragment.expected - 4)

    def read_acl(self, data, direction):
        if len(data) < 5 or le16(data, 3) != len(data) - 5:
            self.acl_gap(data, direction, "invalid_acl")
            return
        flags = le16(data, 1)
        handle = flags & 0x0fff
        if flags >> 14:
            return  # 廣播 ACL 不歸入點對點連線。
        link = self.active.get(handle)
        if link is None:
            return
        pb = (flags >> 12) & 3
        fragment = link.fragments.pop(direction, None)
        if pb == 1:
            if fragment is None:
                self.mark("orphan_continuation", link)
                return
        else:
            if fragment is not None:
                self.mark("interrupted_l2cap", link)
            fragment = self.new_fragment(link, direction)
        fragment.add(data[5:])
        expected = fragment.expected
        if expected is None or fragment.size < expected:
            if pb == 3 or len(data) == 5:
                self.mark("invalid_l2cap", link)
            else:
                link.fragments[direction] = fragment
            return
        if fragment.size > expected or expected == 4:
            self.mark("invalid_l2cap", link)
            return
        cid = le16(fragment.prefix, 2)
        payload, size = fragment.prefix[4:], expected - 4
        smp_cid = 6 if link.transport == "LE" else 7
        if cid == smp_cid:
            self.read_smp(link, direction, payload, size)
        elif cid == 4:
            self.complete_att(link, direction, fragment)

    def consume(self, data, direction, truncated):
        if not data:
            self.lose_links("missing_h4_type")
        elif data[0] == 2:
            if truncated:
                self.acl_gap(data, direction, "truncated_acl")
            else:
                self.read_acl(data, direction)
        elif data[0] == 4:
            if truncated:
                self.lose_links("truncated_hci_event")
            elif direction != 1 or len(data) < 3 or len(data) != 3 + data[2]:
                self.lose_links("invalid_hci_event")
            else:
                self.read_event(data)
        elif data[0] not in (1, 3, 5):
            self.lose_links("unknown_h4_type")

    def read(self, stream: BinaryIO):
        header = stream.read(FILE_HEADER.size)
        if len(header) != FILE_HEADER.size or header[:8] != b"btsnoop\0":
            raise TraceError("無法讀取 btsnoop 檔頭。")
        _, version, transport = FILE_HEADER.unpack(header)
        if version != 1 or transport != 1002:
            raise TraceError("只支援 btsnoop v1 HCI UART (H4, DLT 1002)。")

        drops = 0
        previous_timestamp = None
        while raw := stream.read(RECORD_HEADER.size):
            if len(raw) != RECORD_HEADER.size:
                self.lose_links("truncated_record")
                self.complete = False
                break
            original, included, flags, new_drops, timestamp = RECORD_HEADER.unpack(raw)
            if not 0 <= included <= original <= MAX_H4_PACKET:
                self.lose_links("invalid_record_length")
                self.complete = False
                break
            data = stream.read(included)
            if new_drops != drops:
                self.lose_links("writer_drops")
                drops = new_drops
            if previous_timestamp is not None and timestamp < previous_timestamp:
                self.timestamp_regressions += 1
            previous_timestamp = self.timestamp = timestamp
            if len(data) != included:
                self.lose_links("truncated_record")
                self.complete = False
                break
            self.consume(data, flags & 1, included != original)
        for link in self.active.values():
            link.close_fragments()

    def matching_links(self, peer):
        candidates = {
            link.identity for link in self.links
            if peer is None or peer in (link.identity[1], link.alias)
        }
        if not candidates:
            raise TraceError("無法確認目標。需有相符且成功的 HCI Connection Complete。")
        if len(candidates) > 1:
            if peer is None:
                raise TraceError("有多個 peer，請為此輸入指定目標位址。")
            raise TraceError("指定位址符合多個 peer，無法唯一選定目標。")
        identity = candidates.pop()
        return [link for link in self.links if link.identity == identity]

    def report(self, peer):
        return self.report_links(self.matching_links(peer))

    def report_links(self, links):
        indexes = {link.index: index for index, link in enumerate(links, 1)}
        selected = [event for event in self.events if event[0] in indexes]
        start = selected[0][1]
        return {
            "capture": {
                "file_end": "complete" if self.complete else "incomplete",
                "gaps": dict(sorted(self.gaps.items())),
                "timestamp_regressions": self.timestamp_regressions,
            },
            "connections": [link.summary(indexes[link.index]) for link in links],
            "events": [
                {"connection": indexes[link_id], "t_us": timestamp - start, "direction": direction,
                 "event": kind, "details": details}
                for link_id, timestamp, direction, kind, details in selected
            ],
        }


def peer_bytes(selector):
    if selector is None:
        return None
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", selector):
        raise TraceError("目標位址格式須為六組以冒號分隔的兩位十六進位數字。")
    return bytes.fromhex(selector.replace(":", ""))[::-1]


def timeline(path, selector):
    peer = peer_bytes(selector)
    capture = Capture()
    try:
        with open(path, "rb") as stream:
            capture.read(stream)
    except OSError:
        raise TraceError("無法開啟或讀取輸入檔。") from None
    return capture.report(peer)


def event_sequences(report):
    sequences = [[] for _ in report["connections"]]
    for event in report["events"]:
        details = {field: value for field, value in event["details"].items() if field != "attribute_handle"}
        key = (event["event"], event["direction"], json.dumps(details, sort_keys=True))
        sequences[event["connection"] - 1].append(key)
    return sequences


def compare(left, right):
    left_sequences, right_sequences = event_sequences(left), event_sequences(right)
    count = max(len(left_sequences), len(right_sequences))
    pairs = []
    for index in range(count):
        left_sequence = left_sequences[index] if index < len(left_sequences) else []
        right_sequence = right_sequences[index] if index < len(right_sequences) else []
        left_link = left["connections"][index] if left_sequence else None
        right_link = right["connections"][index] if right_sequence else None
        left_counts, right_counts = Counter(left_sequence), Counter(right_sequence)
        left_transport = left_link["transport"] if left_link else None
        right_transport = right_link["transport"] if right_link else None
        pairs.append({
            "left_id": left_link["id"] if left_link else None,
            "right_id": right_link["id"] if right_link else None,
            "left_transport": left_transport,
            "right_transport": right_transport,
            "sequence_equal": (
                left_transport == right_transport and left_sequence == right_sequence
                if left_link and right_link else None
            ),
            "observation": {
                kind: {
                    "left": left_link["observation"][kind] if left_link else "unknown",
                    "right": right_link["observation"][kind] if right_link else "unknown",
                }
                for kind in OBSERVATIONS
            },
            "differences": [
                {"event": kind, "direction": direction, "details": json.loads(details),
                 "left_count": left_counts[(kind, direction, details)],
                 "right_count": right_counts[(kind, direction, details)]}
                for kind, direction, details in sorted(left_counts.keys() | right_counts.keys())
                if left_counts[(kind, direction, details)] != right_counts[(kind, direction, details)]
            ],
        })
    return {
        "left_capture": left["capture"],
        "right_capture": right["capture"],
        "connections": pairs,
    }


class Parser(argparse.ArgumentParser):
    def __init__(self, **kwargs):
        super().__init__(add_help=False, **kwargs)
        self.add_argument("-h", "--help", action="help", help="顯示使用說明。")

    def error(self, message):
        self.exit(2, "參數無法辨識或有所缺漏。請執行 --help 查看用法。\n")


def main():
    parser = Parser(description="離線分析 Android btsnoop H4 檔案，輸出去識別化的 JSON。")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("timeline", aliases=["replay"], help="依擷取順序重播事件中繼資料。")
    show.add_argument("input", metavar="LOG", help="本機 btsnoop H4 檔案。")
    show.add_argument("--peer", metavar="ADDRESS", help="僅選取這個 peer 的連線。")
    diff = commands.add_parser("diff", help="比較兩份檔案中各自選定 peer 的事件。")
    diff.add_argument("left", metavar="LEFT_LOG", help="左側 btsnoop H4 檔案。")
    diff.add_argument("right", metavar="RIGHT_LOG", help="右側 btsnoop H4 檔案。")
    diff.add_argument("--left-peer", metavar="ADDRESS", help="左側檔案的 peer 位址。")
    diff.add_argument("--right-peer", metavar="ADDRESS", help="右側檔案的 peer 位址。")
    args = parser.parse_args()
    side = ""
    try:
        if args.command == "diff":
            side = "左側："
            left = timeline(args.left, args.left_peer)
            side = "右側："
            right = timeline(args.right, args.right_peer)
            report = compare(left, right)
        else:
            report = timeline(args.input, args.peer)
    except TraceError as error:
        print(f"{side}{error}", file=sys.stderr)
        return 2
    print(json.dumps({"schema_version": 2, **report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
