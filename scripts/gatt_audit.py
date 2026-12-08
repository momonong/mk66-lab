"""離線重播選定裝置的 ATT 事件，核對 handle、UUID 與請求回覆。"""

import json
from pathlib import Path
import sys
from uuid import UUID
from zipfile import BadZipFile
from zlib import error as ZlibError

from scripts.hci_trace import (
    ATT_OPERATIONS, ATT_VALUE_OVERHEAD, Capture, Fragment, Parser, TraceError, le16, peer_bytes,
)
from scripts.pixel_sync import open_log


REQUESTS = {0x02, 0x04, 0x06, 0x08, 0x0a, 0x0c, 0x0e, 0x10, 0x12, 0x16, 0x18, 0x20}
REPLIES = {request + 1 for request in REQUESTS}
OPCODE = {name: code for code, (name, _) in ATT_OPERATIONS.items()}


def uuid_text(value):
    if len(value) == 2:
        return f"{le16(value):04x}"
    return str(UUID(bytes=value[::-1]))


class MetadataFragment(Fragment):
    def __init__(self):
        super().__init__()
        self.public = bytearray()
        self.value_nonzero = False

    def add(self, data):
        previous = self.size
        super().add(data)
        if len(self.prefix) < 5 or le16(self.prefix, 2) != 4 or not self.expected:
            return
        opcode = self.prefix[4]
        overhead = ATT_VALUE_OVERHEAD.get(opcode)
        if overhead is not None and not self.value_nonzero:
            start = max(0, 4 + overhead - previous)
            stop = self.expected - previous
            self.value_nonzero = any(memoryview(data)[start:stop])
        if opcode in {0x04, 0x05, 0x08, 0x09} and self.expected <= 521:
            self.public.extend(memoryview(data)[max(0, 5 - previous):])
        elif opcode in {0x12, 0x52} and self.expected in (8, 9):
            self.public.extend(memoryview(data)[max(0, 7 - previous):self.expected - previous])


class AuditCapture(Capture):
    def new_fragment(self, link, direction):
        return MetadataFragment()

    def mark(self, reason, link=None):
        super().mark(reason, link)
        for affected in self.active.values() if link is None else [link]:
            self.emit(affected, 1, "audit.gap", {"reason": reason})

    def complete_att(self, link, direction, fragment):
        count = len(self.events)
        super().complete_att(link, direction, fragment)
        if len(self.events) == count or self.events[-1][3] != "att.operation":
            return
        public = fragment.public
        details = self.events[-1][4]
        opcode = fragment.prefix[4]
        if details.get("value_length", 0):
            details["value_all_zero"] = not fragment.value_nonzero
        if (opcode == 0x04 and len(public) == 4) or (opcode == 0x08 and len(public) in {6, 20}):
            details["range"] = [le16(public), le16(public, 2)]
            if opcode == 0x08:
                details["type_uuid"] = uuid_text(public[4:])
        elif opcode in {0x05, 0x09} and public:
            details["discovery_bytes"] = public
        elif opcode in {0x12, 0x52} and public in (b"\xa1", b"\xa2"):
            details["query_candidate"] = public.hex()
        elif opcode == 0x12 and len(public) == 2 and le16(public) < 4:
            details["cccd_candidate"] = le16(public)


def discovery_entries(opcode, request, raw):
    if not raw or "range" not in request:
        return {}
    start, end = request["range"]
    if opcode == 0x05 and raw[0] in (1, 2):
        width, value_offset = {1: 4, 2: 18}[raw[0]], 2
    elif opcode == 0x09 and request.get("type_uuid") == "2803" and raw[0] in (7, 21):
        width, value_offset = raw[0], 5
    else:
        return {}
    if len(raw) <= 1 or (len(raw) - 1) % width:
        return {}
    entries = {}
    previous = start - 1
    for offset in range(1, len(raw), width):
        entry = raw[offset:offset + width]
        declaration = le16(entry)
        handle = le16(entry, 3) if opcode == 0x09 else declaration
        if not 0 < start <= declaration <= handle <= end or declaration <= previous:
            return {}
        entries[f"0x{handle:04x}"] = uuid_text(entry[value_offset:])
        previous = handle
    return entries


def audit_link(events):
    pending = {}
    uuids = {"host_to_controller": {}, "controller_to_host": {}}
    previous_uuids = {direction: {} for direction in uuids}
    rows = []
    for event in events:
        kind = event["event"]
        details = event["details"].copy()
        if kind == "audit.gap":
            pending.clear()
            for direction, mapping in uuids.items():
                previous_uuids[direction].update(mapping)
                mapping.clear()
            rows.append({"operation": "擷取缺口", "t_us": event["t_us"], **details})
            continue
        if kind not in {"att.operation", "att.error_response"}:
            continue
        operation = details.pop("operation", "Error Response")
        raw_discovery = details.pop("discovery_bytes", None)
        candidate = details.pop("query_candidate", None)
        cccd = details.pop("cccd_candidate", None)
        direction = event["direction"]
        other = "controller_to_host" if direction == "host_to_controller" else "host_to_controller"
        tick = event["t_us"]
        handle = details.get("attribute_handle")
        row = {"t_us": tick, "direction": direction, "operation": operation, **details}
        opcode = OPCODE.get(operation)
        server = other if opcode in REQUESTS or opcode in {0x52, 0xd2} else direction
        mapping = uuids[server]
        if handle in mapping:
            row["uuid"] = mapping[handle]
        elif handle in previous_uuids[server]:
            row["earlier_discovery_uuid"] = previous_uuids[server][handle]
        if candidate and direction == "host_to_controller":
            if row.get("uuid") == "33f1":
                row["public_value_hex"] = candidate
            elif row.get("uuid") is None:
                row["matches_public_query_byte"] = candidate
        if cccd is not None and "2902" in (row.get("uuid"), row.get("earlier_discovery_uuid")):
            row["cccd_bits_candidate"] = cccd
        rows.append(row)
        if row.get("error_code") == "0x12" or (opcode == 0x1d and row.get("uuid") in {None, "2a05"}):
            mapping.clear()
            previous_uuids[server].clear()
        if opcode in REQUESTS:
            # 固定 ATT bearer 每方向只能有一筆待回覆請求。重疊時無法可靠歸屬。
            pending[direction] = None if direction in pending else row
            continue
        if opcode not in REPLIES and kind != "att.error_response":
            continue
        request = pending.pop(other, None)
        if request is None or tick < request["t_us"]:
            continue
        if kind == "att.error_response":
            if request["operation"] != row["request"] or request.get("attribute_handle", handle) != handle:
                continue
        elif opcode != OPCODE[request["operation"]] + 1:
            continue
        request.update(response=operation, response_us=tick, elapsed_us=tick - request["t_us"])
        row["request_us"] = request["t_us"]
        for field in ("attribute_handle", "uuid", "earlier_discovery_uuid"):
            if field in request:
                row.setdefault(field, request[field])
        discovered = discovery_entries(opcode, request, raw_discovery)
        if discovered:
            row["observed_uuids"] = discovered
            mapping.update(discovered)
    return rows


def audit(stream, selector):
    capture = AuditCapture()
    capture.read(stream)
    timeline = capture.report(peer_bytes(selector))
    events = timeline["events"]
    return {"capture": timeline["capture"], "connections": [
        {**link, "operations": audit_link(e for e in events if e["connection"] == link["id"])}
        for link in timeline["connections"]
    ]}


def query_timing(report):
    """列出同連線的公開 A1 樣式及三秒內手錶送出的通知線索。"""
    results = []
    for link in report["connections"]:
        operations = link["operations"]
        for index, write in enumerate(operations):
            query = write.get("public_value_hex", write.get("matches_public_query_byte"))
            if write["operation"] != "Write Request" or write.get("attribute_handle") != "0x0012" or query != "a1":
                continue
            start = write["t_us"]
            following = [row for row in operations[index + 1:] if 0 <= row["t_us"] - start <= 3_000_000]
            notification = next((row for row in following if row["operation"] == "Handle Value Notification"
                                 and row.get("direction") == "controller_to_host"
                                 and row.get("attribute_handle") == "0x0014" and row.get("value_length") == 2), None)
            end = notification["t_us"] if notification else start + 3_000_000
            between = [row for row in following if row["t_us"] < end]
            results.append({
                "連線": link["id"], "A1 寫入時間微秒": start, "寫入特徵 UUID": write.get("uuid"),
                "寫入回覆微秒": write.get("response_us"),
                "2-byte 通知觀察": "同一連線中觀察到" if notification else "擷取中未觀察到",
                "通知特徵 UUID": notification.get("uuid") if notification else None,
                "寫入開始至通知微秒": notification["t_us"] - start if notification else None,
                "其間同 Handle 寫入次數": sum(row["operation"] in {"Write Request", "Write Command"}
                                            and row.get("direction") == "host_to_controller"
                                            and row.get("attribute_handle") == "0x0012" for row in between),
                "其間擷取缺口": sum(row["operation"] == "擷取缺口" for row in between),
                "可確認是 A1 回應": False,
            })
    return results


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("input", type=Path, help="本機 H4 擷取或支援的診斷 ZIP")
    parser.add_argument("--peer-file", type=Path, required=True, help="本機目標位址檔")
    parser.add_argument("--query-timing", action="store_true", help="只列出 A1 樣式與後續通知的時序")
    args = parser.parse_args()
    try:
        with args.input.open("rb") as source, open_log(source) as stream:
            report = audit(stream, args.peer_file.read_text().strip())
    except TraceError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError, EOFError, BadZipFile, ZlibError):
        print("無法讀取擷取或目標設定。", file=sys.stderr)
        return 2
    print(json.dumps(query_timing(report) if args.query_timing else report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
