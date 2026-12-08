"""離線解析 GloryFit 4.0.12 內 BBPro 的傳輸標頭，每個方向須使用獨立解析器。"""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile


HEADER = struct.Struct("<BBHH")


@dataclass(frozen=True)
class Frame:
    sequence: int
    command_id: int
    payload_length: int
    acknowledged_command: int | None = None
    ack_status: int | None = None

    @property
    def parameter_length(self):
        return self.payload_length - 2

    def metadata(self):
        result = {"sequence": self.sequence, "command_id": f"0x{self.command_id:04x}",
                  "payload_length": self.payload_length, "parameter_length": self.parameter_length}
        if self.command_id == 0:
            result["ack"] = None if self.ack_status is None else {
                "command_id": f"0x{self.acknowledged_command:04x}", "status_byte": f"0x{self.ack_status:02x}"}
        return result


class FrameStream:
    """由已知封包起點分段輸入。保留六位元組標頭，ACK 另解讀三個已知位元組。"""

    def __init__(self):
        self._header = bytearray()
        self._ack = bytearray()
        self._frame = None
        self._remaining = 0
        self._invalid = False

    def feed(self, data: bytes) -> list[Frame]:
        if self._invalid:
            raise ValueError("串流已失去封包邊界，請從已確認的起點重新解析")
        frames = []
        cursor = 0
        while cursor < len(data):
            if self._frame is None:
                take = min(HEADER.size - len(self._header), len(data) - cursor)
                self._header.extend(data[cursor:cursor + take])
                cursor += take
                if self._header[0] != 0xaa:
                    self._invalid = True
                    raise ValueError("BBPro 封包起始標記不符")
                if len(self._header) >= 4 and int.from_bytes(self._header[2:4], "little") < 2:
                    self._invalid = True
                    raise ValueError("BBPro 宣告的負載長度不足以容納命令編號")
                if len(self._header) < HEADER.size:
                    break
                _, sequence, length, command = HEADER.unpack(self._header)
                self._header.clear()
                self._frame = Frame(sequence, command, length)
                self._remaining = self._frame.parameter_length

            take = min(self._remaining, len(data) - cursor)
            if self._frame.command_id == 0 and len(self._ack) < 3:
                keep = min(take, 3 - len(self._ack))
                self._ack.extend(data[cursor:cursor + keep])
            self._remaining -= take
            cursor += take
            if self._remaining == 0:
                if len(self._ack) == 3:
                    command, status = struct.unpack("<HB", self._ack)
                    self._frame = Frame(self._frame.sequence, 0, self._frame.payload_length, command, status)
                frames.append(self._frame)
                self._ack.clear()
                self._frame = None
        return frames

    def finish(self):
        """擷取結尾若停在半個標頭或未收齊的參數區，應回報資料不完整。"""
        if self._invalid or self._header or self._frame is not None:
            raise ValueError("BBPro 串流結束時含有截斷或格式錯誤的封包")


def parse_frame(data: bytes) -> Frame:
    """輸入恰好一個封包，回傳已驗證長度的中繼資料。"""
    stream = FrameStream()
    frames = stream.feed(data)
    stream.finish()
    if len(frames) != 1:
        raise ValueError("輸入必須恰好包含一個完整 BBPro 封包")
    return frames[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="由已確認邊界起始的單方向 BBPro 二進位檔")
    args = parser.parse_args()
    stream = FrameStream()
    try:
        # 完整輸入通過後才輸出 JSONL，暫存的每一列也只有中繼資料。
        with args.file.open("rb") as src, tempfile.SpooledTemporaryFile(
                mode="w+", max_size=1024 * 1024, encoding="utf-8") as output:
            while chunk := src.read(64 * 1024):
                for frame in stream.feed(chunk):
                    output.write(json.dumps(frame.metadata()) + "\n")
            stream.finish()
            if output.tell() == 0:
                raise ValueError("輸入沒有完整 BBPro 封包")
            output.seek(0)
            shutil.copyfileobj(output, sys.stdout)
    except OSError:
        print("無法讀取輸入或寫入摘要。", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
