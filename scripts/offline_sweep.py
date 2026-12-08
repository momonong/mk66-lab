"""在原始資料的記憶體副本上，分批覆蓋錶面資源位元組及 BBPro 標頭值域。"""

import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
import zlib

from scripts.gloryfit_frames import FrameStream
import watchface


ROOT = Path(__file__).resolve().parents[1]
PARAMETERS = memoryview(bytes([0xa5]) * 65533)


def publish(**fields):
    print(json.dumps(fields, ensure_ascii=False), flush=True)


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Sample:
    def __init__(self, directory, record):
        self.name = record["來源"]
        if not self.name or Path(self.name).name != self.name:
            raise ValueError("樣本清單的檔名無效")
        self.path = directory / self.name
        self.data = self.path.read_bytes()
        self.digest = hashlib.sha256(self.data).hexdigest()
        if self.digest != record["SHA256"]:
            raise ValueError("樣本指紋與歷史紀錄不符")
        self.manifest, self.padding, self.resources = watchface.unpack(self.data)
        # 參考解獨立從原檔的 24-byte 表項取出實體偏移。
        offsets = set()
        pos = 24
        while struct.unpack_from("<H", self.data, pos)[0]:
            offsets.add(struct.unpack_from("<I", self.data, pos + 4)[0])
            pos += 24
        self.starts = sorted(offsets)
        self.start = self.starts[0] if self.starts else len(self.data)
        self.size = len(self.data) - self.start
        if watchface.repack(self.manifest, self.padding, self.resources) != self.data:
            raise ValueError("錶面初始回包與原檔不同")

    def verify(self, first, last):
        expected = bytearray(self.data)
        view = memoryview(expected)
        for offset in range(self.start + first, self.start + last):
            index = bisect_right(self.starts, offset) - 1
            block = bytearray(self.resources[index])
            block[offset - self.starts[index]] ^= 0xff
            blocks = self.resources.copy()
            blocks[index] = block
            expected[offset] ^= 0xff
            struct.pack_into("<I", expected, 8, zlib.crc32(view[24:]))
            if watchface.repack(self.manifest, self.padding, blocks) != expected:
                raise ValueError(f"{self.name} 回包與獨立預期值不同，檔案偏移 {offset}")
            expected[offset] ^= 0xff


def verify_header(index):
    # 兩組奇數乘數遍歷 unsigned command／sequence 範圍；只產生記憶體測試資料。
    command = (index * 40503) & 0xffff
    seq = (index * 171) & 0xff
    size = 2 + index % 65534
    header = bytes((0xaa, seq, size & 255, size >> 8, command & 255, command >> 8))
    split = index % 7
    cut = (index * 73) % (size - 1)
    decoder = FrameStream()
    result = []
    for part in (header[:split], header[split:], PARAMETERS[:cut], PARAMETERS[cut:size - 2]):
        result.extend(decoder.feed(part))
    decoder.finish()
    if len(result) != 1 or (result[0].sequence, result[0].command_id, result[0].parameter_length) != (seq, command, size-2):
        raise ValueError(f"BBPro 合成案例 {index} 回報不符")


def verify_ack(index):
    status = (index * 37) & 0xff
    wire = struct.pack("<BBHHHB", 0xaa, index & 0xff, 5, 0, index, status)
    cut = index % (len(wire) + 1)
    decoder = FrameStream()
    frames = decoder.feed(wire[:cut]) + decoder.feed(wire[cut:])
    decoder.finish()
    if len(frames) != 1 or (frames[0].acknowledged_command, frames[0].ack_status) != (index, status):
        raise ValueError(f"BBPro 回覆案例 {index} 的命令或狀態欄位不符")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path, default=ROOT / ".local/watchfaces", help="本機樣本目錄")
    parser.add_argument("--receipt", type=Path, default=ROOT / "evidence/overnight/watchfaces.json", help="歷史指紋 JSON")
    parser.add_argument("--batches", type=int, default=180, help="覆蓋範圍切成幾個互不重疊的批次")
    parser.add_argument("--first-batch", type=int, default=0, help="起始批次，從 0 起算")
    parser.add_argument("--last-batch", type=int, help="停止批次，不含此批")
    parser.add_argument("--duration-minutes", type=int, default=0, help="完整覆蓋的時間窗，0 會連續執行")
    args = parser.parse_args()
    start = time.monotonic()
    end = args.batches if args.last_batch is None else args.last_batch
    if not 0 <= args.first_batch < end <= args.batches <= 65536 or not 0 <= args.duration_minutes <= 240:
        parser.error("批次範圍或時間窗無效")
    total_bytes = total_frames = 0
    try:
        records = json.loads(args.receipt.read_bytes())["快取檔"]
        samples = [Sample(args.cache_dir, record) for record in records]
        if not samples or len({s.name for s in samples}) != len(samples):
            raise ValueError("樣本清單為空或檔名重複")
        files = [ROOT / "watchface.py", ROOT / "scripts/gloryfit_frames.py", Path(__file__).resolve(), args.receipt]
        digests = {p.name: file_digest(p) for p in files}
        publish(狀態="開始", 各錶面待覆蓋位元組={s.name: s.size for s in samples},
                樣本指紋={s.name: s.digest for s in samples}, 程式及收據指紋=digests,
                起始批次=args.first_batch, 停止批次=end, 分割數=args.batches, 全程分鐘=args.duration_minutes)
        for batch in range(args.first_batch, end):
            delay = 60 * args.duration_minutes * (batch - args.first_batch) / max(1, args.batches - 1)
            time.sleep(max(0, start + delay - time.monotonic()))
            for sample in samples:
                first, last = (sample.size * k // args.batches for k in (batch, batch+1))
                sample.verify(first, last)
                total_bytes += last - first
            first, last = (65536 * k // args.batches for k in (batch, batch+1))
            for i in range(first, last):
                verify_header(i)
                verify_ack(i)
            total_frames += last - first
            publish(狀態="批次通過", 批次=batch, 累計資源位元組案例=total_bytes, 累計封包案例=total_frames,
                    累計回覆案例=total_frames, 經過秒數=round(time.monotonic()-start, 2))
        if any(file_digest(s.path) != s.digest for s in samples) or any(file_digest(p) != digests[p.name] for p in files):
            raise ValueError("執行期間來源或程式指紋改變，需重新驗證對應版本")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f"驗證失敗。{exc}", file=sys.stderr)
        return 1
    publish(狀態="完成", 期間資源位元組案例=total_bytes, 期間封包案例=total_frames,
            期間回覆案例=total_frames, 經過秒數=round(time.monotonic()-start, 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
