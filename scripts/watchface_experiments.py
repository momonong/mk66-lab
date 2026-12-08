"""在記憶體內檢查原廠錶面範本的像素、資源與校驗。"""

import argparse
import json
from pathlib import Path
from random import Random
from struct import unpack_from
import sys

import watchface
from scripts.build_watchface import HEIGHT, TARGET_TYPES, WIDTH, build
from scripts.preview_bitcheck import check


def overlays():
    transparent = bytes(WIDTH * HEIGHT * 4)
    icon = bytearray(transparent)
    for y in range(18, 30):
        start = (y * WIDTH + 32) * 4
        icon[start:start + 12 * 4] = bytes((248, 24, 8, 255)) * 12
    panel = bytes((0, 128, 248, 128)) * (WIDTH * HEIGHT)
    rng = Random(66)
    texture = b"".join(bytes((rng.randrange(256), rng.randrange(256), rng.randrange(256), 255))
                       for _ in range(WIDTH * HEIGHT))
    return {"全透明": transparent, "不透明圖示": icon, "半透明色塊": panel, "高色彩變化": texture}


def words(data):
    info = watchface.inspect(data)
    targets = [item for item in info["items"] if item["type"] in TARGET_TYPES]
    return {item["type"]: watchface.image_words(data, info, item, validate_layout=True)
            for item in targets}


def pixel_changes(before, after, overlay):
    changes = 0
    for index in range(WIDTH * HEIGHT):
        old, = unpack_from(">H", before, 2 * index)
        new, = unpack_from(">H", after, 2 * index)
        red, green, blue, alpha = overlay[4 * index:4 * index + 4]
        if ((old ^ new) & 0x20) or (alpha == 0 and old != new):
            raise ValueError("透明像素或色彩字的保留位元改變")
        if alpha == 255:
            expected = ((red & 0xf8) << 8) | ((green & 0xf8) << 3) | (blue >> 3)
            if new & 0xffdf != expected:
                raise ValueError("不透明像素回讀不符")
        changes += old != new
    return changes


def inspect_variants(source):
    manifest, padding, resources = watchface.unpack(source)
    if watchface.repack(manifest, padding, resources) != source:
        raise ValueError("範本無法逐位元組還原")
    before = words(source)
    target_resources = {row["resource"] for row in manifest["items"] if row["type"] in TARGET_TYPES}
    variants = {}
    for label, overlay in overlays().items():
        data = build(overlay, template=source)
        unpacked, new_padding, new_resources = watchface.unpack(data)
        if (unpacked, new_padding) != (manifest, padding) or any(
                new_resources[index] != original for index, original in enumerate(resources)
                if index not in target_resources):
            raise ValueError("未編輯的結構或資源改變")
        after = words(data)
        variants[label] = {
            "檔案大小": len(data), "資料區 CRC32": f"{unpack_from('<I', data, 8)[0]:08x}",
            "改變像素數": {kind: pixel_changes(before[kind], after[kind], overlay) for kind in TARGET_TYPES},
            "與來源位元組一致": data == source,
        }

    # 只改一個原有動態字形表項的座標，以驗證座標與字形資料可獨立回包。
    row = next((row for row in manifest["items"] if row["type"] in {4, 5}
                and row["x"] + row["width"] < WIDTH), None)
    position = None
    if row is not None:
        old_x = row["x"]
        row["x"] += 1
        shifted = watchface.repack(manifest, padding, resources)
        if watchface.unpack(shifted) != (manifest, padding, resources) or words(shifted) != before:
            raise ValueError("移動字形表項時，其餘資料未能保留")
        position = {"類型": row["type"], "原 x": old_x, "新 x": row["x"], "共用資源保留": True}

    changed = check(source)
    return {"錶面 ID": manifest["dial_id"], "來源位元組": len(source), "變體": variants,
            "動態表項座標實驗": position,
            "原檔單位元破壞": {"CRC32 偵測": changed["original_crc_detected_change"],
                               "受影響列數": changed["changed_rows"], "受影響像素數": changed["changed_pixels"]}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("templates", nargs="+", type=Path, metavar="錶面範本")
    args = parser.parse_args()
    try:
        result = [inspect_variants(watchface._read_file(path, watchface.MAX_BYTES))
                  for path in args.templates]
    except (OSError, ValueError) as exc:
        print(f"實驗失敗：{exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
