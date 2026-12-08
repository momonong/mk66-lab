"""唯讀檢查 240 × 280 MK66 錶面容量、CRC32 及逐列壓縮影格。"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from struct import unpack_from
import sys

import watchface
from scripts.build_watchface import COMPRESSION, HEIGHT, MAX_DIAL_BYTES, TARGET_TYPES, WIDTH


def inspect_dial(data):
    if len(data) > MAX_DIAL_BYTES:
        raise ValueError("錶面超過實錶回報的 1 MiB 上限")
    manifest, padding, resources = watchface.unpack(data)
    if (manifest["width"], manifest["height"], manifest["compression"]) != (WIDTH, HEIGHT, COMPRESSION):
        raise ValueError("需要已核對的 240 × 280 逐列 RLE 錶面格式")

    grouped = defaultdict(list)
    for row in manifest["items"]:
        grouped[row["resource"]].append(row)
    for kind in TARGET_TYPES:
        targets = [row for row in manifest["items"] if row["type"] == kind]
        if len(targets) != 1:
            raise ValueError(f"需要一筆 type {kind} 的錶面資源")
        row = targets[0]
        if (row["width"], row["height"], row["x"], row["y"], row["count"]) != (WIDTH, HEIGHT, 0, 0, 1):
            raise ValueError(f"type {kind} 須為全螢幕單影格")
        if len(grouped[row["resource"]]) != 1:
            raise ValueError(f"type {kind} 須使用獨立資源")

    frames = 0
    for index, resource in enumerate(resources):
        layouts = {(row["width"], row["height"], row["count"]) for row in grouped[index]}
        if len(layouts) != 1:
            raise ValueError(f"資源 {index} 由不相容的尺寸或影格數共用")
        (w, h, count), = layouts
        position = 0
        for _ in range(count):
            if position + 4 > len(resource):
                raise ValueError(f"資源 {index} 的宣告影格被截斷")
            end = position + 4 + unpack_from("<I", resource, position)[0]
            if end > len(resource):
                raise ValueError(f"資源 {index} 的影格超出資源邊界")
            watchface.image_words(resource[position:end], {"items": [], "compression_hex": f"{COMPRESSION:08x}"},
                                  {"width": w, "height": h, "offset": 0}, validate_layout=True)
            position = end
        if position != len(resource):
            raise ValueError(f"資源 {index} 含未辨識的尾端資料")
        frames += count

    return {"錶面 ID": manifest["dial_id"], "畫布": [WIDTH, HEIGHT], "位元組": len(data),
            "容量餘額": MAX_DIAL_BYTES - len(data), "資料區 CRC32": f"{unpack_from('<I', data, 8)[0]:08x}",
            "CRC32 涵蓋範圍": [watchface.HEADER.size, len(data)], "表項數": len(manifest["items"]),
            "已驗證實體影格": frames, "跨表項共用資源": sum(len(rows) > 1 for rows in grouped.values()),
            "表後填補位元組": len(padding), "實錶安裝狀態": "待驗證"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dial", type=Path, metavar="錶面檔")
    args = parser.parse_args()
    try:
        report = inspect_dial(watchface._read_file(args.dial, watchface.MAX_BYTES))
    except (OSError, ValueError) as error:
        print(f"檢查失敗：{error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
