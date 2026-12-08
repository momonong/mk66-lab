"""離線讀取 Pixel 的 H4 擷取或 bugreport ZIP，核對所選連線的 BBPro 傳輸標頭。"""

from collections import defaultdict
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
from uuid import UUID
import zipfile
import zlib

from scripts.gloryfit_frames import FrameStream
from scripts.hci_trace import Capture, Fragment, Parser, TraceError, le16, peer_bytes


SERVICE = UUID("000002fd-3c17-d293-8e48-14fe2e4da212").bytes[::-1]
SIG_BASE = UUID("00000000-0000-1000-8000-00805f9b34fb").bytes[::-1]
CHANNELS = {0xfd03: "FD03", 0xfd04: "FD04"}
DISCOVERY = {0x10: (0x2800, 0x11), 0x08: (0x2803, 0x09)}
ATT_OPERATIONS = {0x12: "Write Request", 0x52: "Write Command", 0x1b: "Handle Value Notification"}
MEMBERS = ("FS/data/misc/bluetooth/logs/btsnoop_hci.log", "FS/data/misc/bluedroid/btsnoop_hci.log")


def short_uuid(raw):
    if len(raw) == 2:
        return le16(raw)
    if len(raw) == 16 and raw[:12] == SIG_BASE[:12] and raw[14:] == SIG_BASE[14:]:
        return le16(raw, 12)
    return None


class Session:
    def __init__(self):
        self.service = None
        self.pending = None
        self.handles = {}
        self.streams = {name: FrameStream() for name in CHANNELS.values()}
        self.disabled = set()
        self.gaps = set()
        self.frames = []
        self.mapping_lost = False

    def invalidate(self, reason):
        self.gaps.add(reason)
        self.disabled.update(self.streams)
        self.pending = None
        self.mapping_lost = True

    def request(self, pdu):
        self.pending = None
        if len(pdu) not in (7, 21):
            return
        op = pdu[0]
        start, stop = le16(pdu, 1), le16(pdu, 3)
        if 0 < start <= stop and short_uuid(pdu[5:]) == DISCOVERY[op][0]:
            self.pending = (DISCOVERY[op][1], start, stop)

    def response(self, pdu):
        pending, self.pending = self.pending, None
        if not pending or len(pdu) < 2 or pdu[0] != pending[0]:
            return
        op, first, last = pending
        width = pdu[1]
        valid_sizes = (6, 20) if op == 0x11 else (7, 21)
        if width not in valid_sizes or len(pdu) <= 2 or (len(pdu) - 2) % width:
            self.invalidate("invalid_discovery_response")
            return
        rows = [pdu[pos:pos + width] for pos in range(2, len(pdu), width)]
        handles = [le16(row) for row in rows]
        if handles != sorted(set(handles)) or any(not first <= h <= last for h in handles):
            self.invalidate("invalid_discovery_range")
            return
        for handle, row in zip(handles, rows):
            if op == 0x11:
                end = le16(row, 2)
                if end < handle:
                    self.invalidate("invalid_service_range")
                    return
                if row[4:] == SERVICE:
                    if self.service is not None and self.service != (handle, end):
                        self.invalidate("ambiguous_service")
                        return
                    self.service = (handle, end)
            elif self.service is not None:
                name = CHANNELS.get(short_uuid(row[5:]))
                value = le16(row, 3)
                if name is None or not self.service[0] < handle < value <= self.service[1]:
                    continue
                expected_property = 0x0c if name == "FD03" else 0x10
                if not row[2] & expected_property:
                    continue
                if (name in self.handles and self.handles[name] != value) or any(
                        k != name and v == value for k, v in self.handles.items()):
                    self.invalidate("ambiguous_characteristic")
                    return
                self.handles[name] = value

    def channel_for(self, op, direction, handle):
        if direction == 0 and op in (0x12, 0x52):
            name = "FD03"
        elif direction == 1 and op == 0x1b:
            name = "FD04"
        else:
            return None
        if name not in self.disabled and self.handles.get(name) == handle:
            return name
        return None

    def finish(self, number):
        for name, decoder in self.streams.items():
            if name not in self.disabled:
                try:
                    decoder.finish()
                except ValueError:
                    self.gaps.add("incomplete_frame_" + name.lower())
        return {"connection": number, "service_observed": self.service is not None,
                "fd03_handle": self.handle_text("FD03"), "fd04_handle": self.handle_text("FD04"),
                "frames": self.frames, "gaps": sorted(self.gaps)}

    def handle_text(self, name):
        value = self.handles.get(name)
        return None if self.mapping_lost or value is None else f"0x{value:04x}"


class AttributeFragment(Fragment):
    """僅備存探索宣告。已確認的兩個值通道只暫存封包解析進度，直到 L2CAP 收齊。"""

    def __init__(self, session, direction):
        super().__init__()
        self.session = session
        self.direction = direction
        self.discovery = bytearray()
        self.name = None
        self.decoder = None
        self.complete_frames = []
        self.invalid = False

    def add(self, data):
        prior = self.size
        super().add(data)
        if len(self.prefix) < 5 or le16(self.prefix, 2) != 4:
            return
        op = self.prefix[4]
        pending = self.session.pending
        is_request = self.direction == 0 and op in DISCOVERY
        is_response = self.direction == 1 and pending and op == pending[0]
        if is_request or is_response:
            # 只保留標準探索類型的請求及其已配對的宣告清單。限制為 ATT 最大 MTU。
            limit = 21 if is_request else 517
            if self.expected - 4 <= limit:
                self.discovery.extend(data[max(0, 4 - prior):])
            return
        if len(self.prefix) < 7:
            return
        self.name = self.session.channel_for(op, self.direction, le16(self.prefix, 5))
        if self.name is None or self.invalid:
            return
        if self.expected - 4 > 517:
            self.invalid = True
            return
        if self.decoder is None:
            self.decoder = deepcopy(self.session.streams[self.name])
        try:
            self.complete_frames.extend(self.decoder.feed(memoryview(data)[max(0, 7 - prior):]))
        except ValueError:
            self.invalid = True

    def publish(self, timestamp):
        op = self.prefix[4]
        state = self.session
        if self.direction == 0 and op in DISCOVERY:
            if self.discovery:
                state.request(self.discovery)
            else:
                state.pending = None
        elif self.direction == 1 and op in (0x09, 0x11):
            state.response(self.discovery)
        elif self.direction == 0 and op in (0x02, 0x04, 0x06, 0x0a, 0x0c, 0x0e, 0x12, 0x16, 0x18, 0x20):
            state.pending = None
        elif self.direction == 1 and op == 0x01:
            state.pending = None
            if len(self.prefix) >= 9:
                if self.prefix[8] == 0x12:
                    state.invalidate("database_out_of_sync")
                elif self.prefix[5] == 0x12 and state.handles.get("FD03") == le16(self.prefix, 6):
                    state.gaps.add("write_request_rejected_fd03")
                    state.disabled.add("FD03")
        elif self.direction == 1 and op == 0x1d and state.handles:
            # 未辨識的 indication 可能是 Service Changed，保守停止沿用 handle。
            state.invalidate("unresolved_indication")
        if self.name is None:
            return
        if self.invalid:
            state.gaps.add("invalid_frame_" + self.name.lower())
            state.disabled.add(self.name)
        elif self.decoder is not None and self.name not in state.disabled:
            state.streams[self.name] = self.decoder
            for frame in self.complete_frames:
                state.frames.append({"t_us": timestamp, "characteristic": self.name,
                                     "att_operation": ATT_OPERATIONS[op], **frame.metadata()})


class SelectedCapture(Capture):
    def __init__(self, targets, start_time):
        super().__init__()
        self.targets = {link.index: (link.identity, Session()) for link in targets}
        self.start_time = start_time

    def session_for(self, link):
        target = self.targets.get(link.index)
        if target and link.transport == "LE" and link.identity == target[0]:
            return target[1]
        return None

    def new_fragment(self, link, direction):
        session = self.session_for(link)
        if session is not None:
            return AttributeFragment(session, direction)
        return super().new_fragment(link, direction)

    def complete_att(self, link, direction, fragment):
        if isinstance(fragment, AttributeFragment):
            fragment.publish(self.timestamp - self.start_time)
        super().complete_att(link, direction, fragment)

    def mark(self, reason, link=None):
        super().mark(reason, link)
        affected = [link] if link is not None else self.active.values()
        for active in affected:
            session = self.session_for(active)
            if session is not None:
                session.invalidate(reason)

    def emit(self, link, direction, kind, details):
        # 一般事件的時間軸已由第一次讀取產生，此處只需要連線生命週期。
        pass


@contextmanager
def open_log(source):
    head = source.read(4)
    source.seek(0)
    if head[:2] != b"PK":
        yield source
        return
    with zipfile.ZipFile(source) as archive:
        entries = [m for m in archive.infolist() if m.filename in MEMBERS]
        if len(entries) != 1:
            raise TraceError("診斷 ZIP 需要一份可唯一確認的現行 btsnoop_hci.log。過期與其他路徑不會自動代用。")
        with archive.open(entries[0]) as stream:
            yield stream


def selected_frames(stream, first, links, numbers):
    targets = [links[number - 1] for number in numbers]
    origin = next(e[1] for e in first.events
                  if e[0] == links[0].index and e[3] == "hci.connection_complete")
    second = SelectedCapture(targets, origin)
    stream.seek(0)
    second.read(stream)
    results = []
    for number, target in zip(numbers, targets):
        if len(second.links) <= target.index:
            raise TraceError("兩次讀取的連線歸屬不一致。")
        checked = second.links[target.index]
        if (checked.identity, checked.transport) != (target.identity, target.transport):
            raise TraceError("兩次讀取的連線歸屬不一致。")
        session = second.targets[target.index][1]
        if target.transport != "LE":
            session.gaps.add("not_le")
        session.gaps.update(target.gaps)
        results.append(session.finish(number))
    return results


def security_timing(timeline, number, events):
    """依檔案順序整理所選連線，保留各協定原有的錯誤欄位與方向。"""
    link = timeline["connections"][number - 1]
    regressions = timeline["capture"]["timestamp_regressions"]
    milestones = []
    start = previous = None
    for event in events:
        if event["event"] == "att.operation":
            continue
        timestamp = event["t_us"]
        if start is None:
            start = timestamp
        milestones.append({
            "event": event["event"], "direction": event["direction"], "details": event["details"],
            "t_us": timestamp, "since_connect_us": None if regressions else timestamp - start,
            "since_previous_milestone_us": (
                timestamp - previous if previous is not None and not regressions else None
            ),
        })
        previous = timestamp
    return {"connection": number, "closed": link["closed"], "gaps": link["gaps"],
            "capture_clock_regressions": regressions, "milestones": milestones}


def analyze_links(stream, first, links, number=None, *, list_only=False, all_connections=False):
    """依同一目標的已選連線組裝報告，第二遍抽取 BBPro 的已確認欄位。"""
    timeline = first.report_links(links)
    result = {"schema_version": 1, "timeline": timeline, "bbpro": None, "security_timing": None}
    if list_only:
        return result
    if not all_connections:
        if number is None:
            if len(links) != 1:
                raise TraceError("目標有多次連線，請以 --connection 指定從 1 起算的連線序號。")
            number = 1
        if not 1 <= number <= len(links):
            raise TraceError("所選連線序號超出這份擷取的範圍。")
    numbers = range(1, len(links) + 1) if all_connections else (number,)
    events = defaultdict(list)
    for event in timeline["events"]:
        events[event["connection"]].append(event)
    frames = selected_frames(stream, first, links, numbers)
    per_link = [{"bbpro": bbpro, "security_timing": security_timing(timeline, n, events[n])}
                for n, bbpro in zip(numbers, frames)]
    if all_connections:
        result["connection_details"] = per_link
    else:
        result.update(per_link[0])
    return result


def analyze_stream(stream, selector, number=None, *, list_only=False, all_connections=False):
    """讀取可定位的 H4 資料。選擇全部連線時仍只讀取兩次。"""
    peer = peer_bytes(selector)
    first = Capture()
    first.read(stream)
    return analyze_links(stream, first, first.matching_links(peer), number, list_only=list_only,
                         all_connections=all_connections)


def analyze(path, selector, number=None, *, list_only=False, all_connections=False):
    with path.open("rb") as src:
        before = os.fstat(src.fileno())
        with open_log(src) as stream:
            result = analyze_stream(stream, selector, number, list_only=list_only,
                                    all_connections=all_connections)
        after = os.fstat(src.fileno())
    fields = ("st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, field) != getattr(after, field) for field in fields):
        raise TraceError("讀取期間擷取檔發生變動，請使用已完成的副本。")
    return result


def main():
    p = Parser(description=__doc__)
    p.add_argument("input", type=Path, help="本機 H4 btsnoop 或 Android bugreport ZIP")
    p.add_argument("--peer", help="本次擷取的目標位址，有多個 peer 時必填")
    action = p.add_mutually_exclusive_group()
    action.add_argument("--connection", type=int, help="所選 peer 的第幾次連線，從 1 起算")
    action.add_argument("--list-connections", action="store_true", help="先列去識別化時間軸與連線序號")
    action.add_argument("--all-connections", action="store_true", help="解析所選裝置的每次連線")
    args = p.parse_args()
    try:
        result = analyze(args.input, args.peer, args.connection, list_only=args.list_connections,
                         all_connections=args.all_connections)
    except TraceError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, EOFError, zipfile.BadZipFile, zlib.error, RuntimeError):
        print("無法讀取或解壓這份本機診斷資料。", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
