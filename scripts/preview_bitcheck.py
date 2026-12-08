"""在記憶體中變更壓縮預覽第一個色彩字的一個位元，計算像素差異。"""

import argparse
import json
from pathlib import Path
import struct
import zlib

from watchface import MAX_BYTES, inspect, preview_pixels


def check(data):
    info = inspect(data)
    width, height, before = preview_pixels(data, info)
    if int(info["compression_hex"], 16) & 0xffffff00 != 0x02ff0100:
        raise ValueError("此實驗需要逐列 RLE 預覽")
    item = next(item for item in info["items"] if item["type"] == 10)
    base = item["offset"] + 4
    rows = struct.unpack_from(f"<{height}I", data, base)
    first_run = base + rows[0]
    # 指令前兩個位元組是色彩數及重複數，之後才是大端序的第一個色彩字。
    index = first_run + 3
    copy = bytearray(data)
    copy[index] ^= 1
    stored_crc, = struct.unpack_from("<I", data, 8)
    if zlib.crc32(memoryview(copy)[24:]) == stored_crc:
        raise ValueError("單一位元變更未被資料區 CRC32 偵測")
    # 保留原始索引和 CRC，僅將記憶體內的圖像資料交給解碼器。
    _, _, after = preview_pixels(copy, info)
    changed = 0
    changed_rows = set()
    for pixel in range(width * height):
        start = pixel * 3
        old, new = before[start:start + 3], after[start:start + 3]
        if old == new:
            continue
        if old[:2] != new[:2] or (old[2] ^ new[2]) != 8:
            raise ValueError("差異超出預期的藍色色階")
        changed += 1
        changed_rows.add(pixel // width)
    if not changed or before[:3] == after[:3]:
        raise ValueError("第一個色彩字的變更未反映在首個像素")
    return {"dial_id": info["dial_id"], "input_sha256": info["sha256"], "width": width,
            "height": height, "distinct_row_offsets": len(set(rows)),
            "first_run_repeat": data[first_run + 1], "byte_offset": index,
            "changed_pixels": changed, "changed_rows": len(changed_rows),
            "first_pixel_rgb_before": list(before[:3]), "first_pixel_rgb_after": list(after[:3]),
            "original_crc_detected_change": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="本機錶面檔案")
    args = parser.parse_args()
    try:
        with args.input.open("rb") as source:
            result = check(source.read(MAX_BYTES + 1))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"無法完成預覽比對。{exc}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
