"""等待本機 Pixel 診斷檔完成寫入，輸出去識別藍牙報告。"""

from contextlib import contextmanager, nullcontext
import ctypes
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import struct
import sys
import tempfile
from uuid import uuid4
import zipfile
import zlib

from scripts.hci_trace import Capture, Parser, TraceError, peer_bytes
from scripts.pixel_sync import analyze_links, open_log


ROOT = Path(__file__).resolve().parents[1]
DIRECT = {"pixel.zip", "btsnoop_hci.log"}
QUEUED = re.compile(r"[0-9a-f]{32}-(?:pixel\.zip|btsnoop_hci\.log)")
H4_LIMIT = 64 * 1024**2
INPUT_LIMIT = 2 * 1024**3
CHUNK = 1024**2
IN_CLOSE_WRITE, IN_MOVED_TO = 0x08, 0x80
IN_WATCH_LOST, IN_Q_OVERFLOW = 0x400 | 0x800 | 0x8000, 0x4000
EVENT = struct.Struct("=iIII")


def desktop_comparison(analysis):
    pixel = []
    for link, parsed in zip(analysis["timeline"]["connections"], analysis["connection_details"]):
        milestones = parsed["security_timing"]["milestones"]
        pixel.append({
            "connection": link["id"], "transport": link["transport"], "closed": link["closed"],
            "gaps": link["gaps"], "observation": link["observation"],
            "smp_failures": [e for e in milestones if e["event"] == "smp.pairing_failed"],
            "encryption_events": [e for e in milestones if e["event"] == "hci.encryption_change"],
            "att_errors": [e for e in milestones if e["event"] == "att.error_response"],
            "bbpro_service_observed": parsed["bbpro"]["service_observed"],
        })
    return {"desktop": None, "pixel": pixel,
            "scope": "未提供桌機量測。SMP、HCI 與 ATT 各自保留協定層和錯誤碼。"}


def private_directory(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise TraceError("收件與報告目錄須為擁有者專用的一般目錄（0700）。")


@contextmanager
def regular_input(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise TraceError("只接受本機一般檔案。")
        yield stream


@contextmanager
def closed_for_snapshot(stream):
    # 直接投遞的舊關檔事件，可能早於監聽器看到的另一輪覆寫。
    def writer_arrived(signum, frame):
        raise TraceError("有新的寫入端要求開檔，等待下一次關檔事件。")

    previous = signal.signal(signal.SIGIO, writer_arrived)
    try:
        try:
            fcntl.fcntl(stream.fileno(), fcntl.F_SETLEASE, fcntl.F_RDLCK)
        except BlockingIOError:
            raise TraceError("收件檔案仍有開啟的寫入端，等待關檔。") from None
        except (OSError, AttributeError):
            raise TraceError("檔案系統無法確認直接寫入已完成，請以 submit 原子投遞。") from None
        try:
            yield
        finally:
            fcntl.fcntl(stream.fileno(), fcntl.F_SETLEASE, fcntl.F_UNLCK)
    finally:
        signal.signal(signal.SIGIO, previous)


def stamp(stream):
    info = os.fstat(stream.fileno())
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def copy_bounded(source, destination, limit, digest=None):
    size = 0
    while chunk := source.read(CHUNK):
        size += len(chunk)
        if size > limit:
            raise TraceError("診斷資料超過本機收件大小上限。")
        destination.write(chunk)
        if digest is not None:
            digest.update(chunk)


@contextmanager
def processor_lock(inbox, *, submitter=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(inbox / ".watch.lock", flags, 0o600)
    try:
        try:
            mode = fcntl.LOCK_SH if submitter else fcntl.LOCK_EX
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


def publish(tmp, path):
    tmp.flush()
    os.fsync(tmp.fileno())
    os.link(tmp.name, path)


def report_key(inbox):
    path = inbox / ".report-key"
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=inbox, prefix=".part-") as temp:
            temp.write(secrets.token_bytes(32))
            try:
                publish(temp, path)
            except FileExistsError:
                pass
    with regular_input(path) as stream:
        key = stream.read(33)
    if len(key) != 32:
        raise TraceError("本機報告索引金鑰格式有誤。")
    return key


def configured_peer(inbox):
    try:
        with regular_input(inbox / ".peer") as stream:
            selector = stream.read(64).decode("ascii").strip().upper()
    except FileNotFoundError:
        return None
    except UnicodeError:
        raise TraceError("本機目標設定格式有誤。") from None
    peer_bytes(selector)
    return selector


def analyze_delivery(path, inbox, output, key):
    selector = configured_peer(inbox)
    digest = hmac.new(key, b"pixel-analysis-v2\n", "sha256")
    with tempfile.TemporaryFile(dir=inbox) as snapshot:
        with regular_input(path) as src:
            guard = closed_for_snapshot(src) if path.name in DIRECT else nullcontext()
            with guard:
                before = stamp(src)
                if before[2] > INPUT_LIMIT:
                    raise TraceError("診斷檔超過本機收件大小上限。")
                with open_log(src) as raw:
                    copy_bounded(raw, snapshot, H4_LIMIT, digest)
                if stamp(src) != before:
                    raise TraceError("診斷檔仍在變動，請在寫入完成後再投遞。")
        snapshot.seek(0)
        capture = Capture()
        capture.read(snapshot)
        if not capture.complete:
            raise TraceError("H4 紀錄截斷或長度無效，請投遞已完成的檔案。")
        links = capture.matching_links(peer_bytes(selector))
        address_type, address = links[0].identity
        digest.update(bytes((address_type,)) + address)
        report = output / (digest.hexdigest()[:32] + ".json")
        if report.exists():
            print(f"已有同一份分析 {report.name}", flush=True)
            return
        analysis = analyze_links(snapshot, capture, links, all_connections=True)
    result = {
        "schema_version": 1, "identity_basis": "configured_peer" if selector else "single_peer_in_file",
        "identity_note": ("依本機設定選取目標，與桌機紀錄的對應由設定來源核對。" if selector else
                          "擷取中只有一個可辨識的裝置，與桌機目標的同一性仍待確認。"),
        "analysis": analysis, "desktop_comparison": desktop_comparison(analysis),
    }
    with tempfile.NamedTemporaryFile(dir=output, prefix=".part-") as temp:
        temp.write((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
        try:
            publish(temp, report)
        except FileExistsError:
            print(f"已有同一份分析 {report.name}", flush=True)
        else:
            print(f"已產生去識別報告 {report.name}", flush=True)


def process(path, inbox, output, key):
    try:
        analyze_delivery(path, inbox, output, key)
    except TraceError as exc:
        print(f"收件待處理。{exc}", file=sys.stderr, flush=True)
    except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError, zlib.error):
        print("收件待處理。無法完整讀取 ZIP 診斷成員。", file=sys.stderr, flush=True)
    except OSError:
        print("收件待處理。無法讀取輸入或寫入報告。", file=sys.stderr, flush=True)
    else:
        return 0
    return 2


def enqueue(source, inbox):
    staged = None
    try:
        with regular_input(source) as stream:
            before = stamp(stream)
            head = stream.read(8)
            if head.startswith(b"PK"):
                name, limit = "pixel.zip", INPUT_LIMIT
            elif head == b"btsnoop\0":
                name, limit = "btsnoop_hci.log", H4_LIMIT
            else:
                raise TraceError("請投遞 Android 診斷 ZIP 或原始 H4 btsnoop。")
            if before[2] > limit:
                raise TraceError("診斷檔超過本機收件大小上限。")
            stream.seek(0)
            with tempfile.NamedTemporaryFile(dir=inbox, prefix=".part-", delete=False) as tmp:
                staged = Path(tmp.name)
                copy_bounded(stream, tmp, limit)
                if stamp(stream) != before:
                    raise TraceError("來源仍在變動，請在寫入完成後再投遞。")
                tmp.flush()
                os.fsync(tmp.fileno())
        # 關閉暫存檔後才移入佇列，收件端可直接確認同一份 inode。
        return staged.rename(inbox / f"{uuid4().hex}-{name}")
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


@contextmanager
def event_source(inbox):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify")
    try:
        mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_WATCH_LOST
        if libc.inotify_add_watch(fd, os.fsencode(inbox), mask) < 0:
            raise OSError(ctypes.get_errno(), "inotify")
        yield fd
    finally:
        os.close(fd)


def events(fd):
    data = os.read(fd, 65536)
    offset = 0
    while offset < len(data):
        _, mask, _, size = EVENT.unpack_from(data, offset)
        offset += EVENT.size
        name = os.fsdecode(data[offset:offset + size].split(b"\0", 1)[0])
        offset += size
        yield mask, name


def queued_names(inbox):
    return {path.name for path in inbox.iterdir() if QUEUED.fullmatch(path.name)}


def watch(inbox, output, key):
    with event_source(inbox) as fd:
        pending = queued_names(inbox)
        print("監聽已啟動，等待本機診斷檔。", flush=True)
        while True:
            for name in sorted(pending):
                process(inbox / name, inbox, output, key)
            pending.clear()
            for mask, name in events(fd):
                if mask & IN_WATCH_LOST:
                    raise TraceError("收件目錄已移動或移除，請重新啟動監聽。")
                if mask & IN_Q_OVERFLOW:
                    pending.update(queued_names(inbox))
                    print("事件佇列溢出，已補掃原子投遞項目。直接複製的檔案可重新投遞。",
                          file=sys.stderr, flush=True)
                elif mask & IN_MOVED_TO and QUEUED.fullmatch(name):
                    pending.add(name)
                elif mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                    if name in DIRECT:
                        pending.add(name)
                    elif name == ".peer":
                        pending.update(queued_names(inbox))


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("action", choices=("watch", "submit"), help="開始監聽或原子投遞已存妥的診斷檔")
    parser.add_argument("source", type=Path, nargs="?", help="僅投遞時需要來源檔案")
    parser.add_argument("--inbox", type=Path, default=ROOT / ".local/incoming", help="私人收件目錄")
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/pixel_analysis", help="本機報告目錄")
    args = parser.parse_args()
    if (args.action == "submit") != (args.source is not None):
        parser.error("submit 需要一個來源檔案，watch 只需提供目錄。")
    try:
        private_directory(args.inbox)
        private_directory(args.output)
        if args.action == "submit":
            target = enqueue(args.source, args.inbox)
        with processor_lock(args.inbox, submitter=args.action == "submit") as acquired:
            if args.action == "submit":
                if not acquired:
                    print("檔案已投遞，由本機監聽程序接手。")
                    return 0
                return process(target, args.inbox, args.output, report_key(args.inbox))
            if not acquired:
                raise TraceError("已有本機程序處理這個收件目錄。")
            watch(args.inbox, args.output, report_key(args.inbox))
    except KeyboardInterrupt:
        print("本機監聽已停止。")
        return 0
    except TraceError as exc:
        print(exc, file=sys.stderr)
    except (OSError, AttributeError):
        print("無法開啟本機收件流程，請核對目錄權限與 Linux inotify。", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
