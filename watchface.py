"""離線檢查 GloryFit 錶面、輸出預覽，或將錶面拆成可無損重建的本機資源。

格式參考 janaboy74/wfeditormk66 的 src/watchface.h、watchface.cpp、base.cpp，
版本 03509d87e653a0cf6bc96996ce483976053704a0（上游 GPL-3.0）。
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import zlib


MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 256
HEADER = struct.Struct("<IIIHHII")
ROW = struct.Struct("<HHIHHHHBBHI")
ITEM_FIELDS = ("type", "width", "resource", "height", "x", "y", "reserved1",
               "count", "copy_image", "reserved2", "clock_hands_le32")
HEADER_FIELDS = ("dial_id", "width", "height", "compression", "extra")


def inspect(data):
    if not 26 <= len(data) <= MAX_BYTES:
        raise ValueError("錶面大小超出支援範圍")
    dial_id, size, crc, width, height, fmt, extra = HEADER.unpack_from(data)
    if size != len(data) - 24 or zlib.crc32(data[24:]) != crc:
        raise ValueError("錶面長度或 CRC32 不符")
    if not 0 < width <= 1024 or not 0 < height <= 1024:
        raise ValueError("螢幕尺寸無效")
    items, offset = [], 24
    while True:
        if offset + 2 > len(data):
            raise ValueError("項目表缺少結尾標記")
        if struct.unpack_from("<H", data, offset)[0] == 0:
            break
        if offset + ROW.size > len(data) or len(items) >= MAX_ITEMS:
            raise ValueError("項目表截斷或項目數過多")
        kind, w, pos, h, x, y, _, count, opaque, _, _ = ROW.unpack_from(data, offset)
        if not (0 < w <= 1024 and 0 < h <= 1024 and 0 < count <= 64 and pos < len(data)):
            raise ValueError("圖像尺寸、影格數或偏移無效")
        items.append(dict(type=kind, width=w, height=h, offset=pos, x=x, y=y, count=count, opaque=bool(opaque)))
        offset += 24
    if any(i["offset"] < offset + 2 for i in items):
        raise ValueError("圖像與項目表重疊")
    return dict(dial_id=dial_id, size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                crc32_valid=True, width=width, height=height, compression_hex=f"{fmt:08x}",
                extra_header_hex=f"{extra:08x}", items=items)


def unpack(data):
    """按實體偏移分割原始資源，同址表項會共用同一個資源編號。"""
    info = inspect(data)
    offsets = sorted({item["offset"] for item in info["items"]})
    resource_ids = {pos: i for i, pos in enumerate(offsets)}
    items = []
    for i in range(len(info["items"])):
        row = dict(zip(ITEM_FIELDS, ROW.unpack_from(data, HEADER.size + i * ROW.size)))
        row["resource"] = resource_ids[row["resource"]]
        items.append(row)

    table_end = HEADER.size + len(items) * ROW.size + 2
    ends = offsets[1:] + [len(data)]
    resources = [data[start:end] for start, end in zip(offsets, ends)]
    padding = data[table_end:offsets[0] if offsets else len(data)]
    manifest = {
        "schema": 1, "dial_id": info["dial_id"], "width": info["width"], "height": info["height"],
        "compression": int(info["compression_hex"], 16), "extra": int(info["extra_header_hex"], 16),
        "resource_count": len(resources), "items": items,
    }
    return manifest, padding, resources


def _validate_manifest(manifest):
    keys = {"schema", "resource_count", "items", *HEADER_FIELDS}
    if not isinstance(manifest, dict) or set(manifest) != keys:
        raise ValueError("錶面清單的欄位不完整或有未知欄位")
    if any(type(manifest[k]) is not int for k in keys - {"items"}):
        raise ValueError("錶面標頭欄位須為整數")
    count, rows = manifest["resource_count"], manifest["items"]
    if manifest["schema"] != 1 or not 0 <= count <= MAX_ITEMS:
        raise ValueError("不支援的清單版本或資源數量")
    if not isinstance(rows, list) or len(rows) > MAX_ITEMS:
        raise ValueError("錶面項目數量超出範圍")
    for row in rows:
        if not isinstance(row, dict) or set(row) != set(ITEM_FIELDS):
            raise ValueError("錶面項目欄位不完整或有未知欄位")
        if any(type(row[k]) is not int for k in ITEM_FIELDS) or row["type"] == 0:
            raise ValueError("錶面項目欄位或類型無效")
    if {r["resource"] for r in rows} != set(range(count)):
        raise ValueError("資源編號缺漏、超界或有未引用資源")


def repack(manifest, padding, resources):
    """重建表格、共享偏移、長度與 CRC32，保留未知的資源內容。"""
    _validate_manifest(manifest)
    if len(resources) != manifest["resource_count"] or any(not block for block in resources):
        raise ValueError("錶面資源數量不符或含有空資源")
    rows = manifest["items"]
    cursor = HEADER.size + len(rows) * ROW.size + 2 + len(padding)
    offsets = []
    for block in resources:
        offsets.append(cursor)
        cursor += len(block)
    if cursor > MAX_BYTES:
        raise ValueError("錶面超過檔案大小上限")
    table = bytearray()
    try:
        for row in rows:
            values = [row[key] for key in ITEM_FIELDS]
            values[2] = offsets[row["resource"]]
            table.extend(ROW.pack(*values))
        body = b"".join((table, b"\0\0", padding, *resources))
        header = HEADER.pack(manifest["dial_id"], len(body), zlib.crc32(body),
                             manifest["width"], manifest["height"], manifest["compression"], manifest["extra"])
    except struct.error as exc:
        raise ValueError("錶面欄位超過原格式的整數範圍") from exc
    data = header + body
    inspect(data)
    return data


def _read_file(path, limit, *, member=False):
    # 只允許一般檔案，從解包目錄載入時也不跟隨成員的符號連結。
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if member:
        if path.is_symlink():
            raise ValueError("資源成員必須是本目錄內的一般檔案")
        flags |= getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("檔案類型或大小不符合範圍")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("檔案超過大小上限")
    return data


def _write_new(path, data):
    # 完整寫妥後才發佈新檔，遇到同名檔案保留舊內容。
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.link(tmp.name, path)


def _resource_name(index):
    return f"resource-{index:03d}.bin"


def unpack_directory(data, folder):
    manifest, padding, resources = unpack(data)
    folder.mkdir()
    written = []
    try:
        files = [("padding.bin", padding)]
        files.extend((_resource_name(i), block) for i, block in enumerate(resources))
        files.append(("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode()))
        for name, content in files:
            path = folder / name
            _write_new(path, content)
            written.append(path)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        folder.rmdir()
        raise
    return manifest


def repack_directory(folder):
    raw = _read_file(folder / "manifest.json", 256 * 1024, member=True)
    try:
        manifest = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("清單不是可讀的 JSON 物件，或巢狀層數過深") from exc
    _validate_manifest(manifest)
    count = manifest["resource_count"]
    names = {_resource_name(i) for i in range(count)}
    if {p.name for p in folder.glob("resource-*.bin")} != names:
        raise ValueError("解包目錄的資源檔與清單不一致")
    limit = MAX_BYTES - HEADER.size - ROW.size * len(manifest["items"]) - 2
    padding = _read_file(folder / "padding.bin", limit, member=True)
    remaining = limit - len(padding)
    resources = []
    for i in range(count):
        block = _read_file(folder / _resource_name(i), remaining, member=True)
        resources.append(block)
        remaining -= len(block)
    return repack(manifest, padding, resources)


def image_words(data, info, item, *, validate_layout=False):
    """在單一資源的範圍內解碼第一個影格，保留大端序的原始 16-bit 色彩字。"""
    w, h, pos = item["width"], item["height"], item["offset"]
    boundary = min([i["offset"] for i in info["items"] if i["offset"] > pos] + [len(data)])
    pixels = bytearray()
    fmt = int(info["compression_hex"], 16)
    if fmt & 0xffffff00 == 0x02ff0100:
        if pos + 4 + h * 4 > boundary:
            raise ValueError("壓縮影格截斷")
        frame_end = pos + 4 + struct.unpack_from("<I", data, pos)[0]
        if not pos + 4 + h * 4 <= frame_end <= boundary:
            raise ValueError("壓縮影格長度無效")
        rows = struct.unpack_from(f"<{h}I", data, pos + 4)
        scanlines = set()
        for row in rows:
            cursor = pos + 4 + row
            row_start = cursor
            if cursor < pos + 4 + h * 4:
                raise ValueError("掃描列與列偏移表重疊")
            line = bytearray()
            while len(line) < w * 2:
                if cursor + 2 > frame_end:
                    raise ValueError("RLE 指令截斷")
                size, repeat = data[cursor:cursor + 2]
                cursor += 2
                if not size or not repeat or cursor + 2 * size > frame_end:
                    raise ValueError("RLE 像素段無效")
                if len(line) + 2 * size * repeat > w * 2:
                    raise ValueError("RLE 像素段超出當列寬度")
                for k in range(size):
                    line.extend(data[cursor + k*2:cursor + k*2 + 2] * repeat)
                cursor += size * 2
            pixels.extend(line)
            if validate_layout:
                scanlines.add((row_start, cursor))
        if validate_layout:
            next_offset = pos + 4 + h * 4
            for start, end in sorted(scanlines):
                if next_offset != start:
                    raise ValueError("掃描列間有未辨識區段或重疊")
                next_offset = end
            if next_offset != frame_end:
                raise ValueError("掃描列未涵蓋完整影格")
    elif fmt == 0:
        if pos + w * h * 2 > boundary:
            raise ValueError("未壓縮的預覽截斷")
        pixels.extend(data[pos:pos + w*h*2])
    else:
        raise ValueError("無法辨認預覽壓縮格式")
    return bytes(pixels)


def rle_frame(width, height, words):
    """將一幅色彩字影像編為逐列 RLE 影格。"""
    if not (0 < width <= 1024 and 0 < height <= 1024 and len(words) == width * height * 2):
        raise ValueError("色彩字數量與影格尺寸不符")
    offsets = bytearray()
    segments = bytearray()
    row_bytes = width * 2
    for start in range(0, len(words), row_bytes):
        offsets.extend(struct.pack("<I", height * 4 + len(segments)))
        end = start + row_bytes
        for offset in range(start, end, 510):
            run = words[offset:min(offset + 510, end)]
            count = len(run) // 2
            if run == run[:2] * count:
                segments.extend(bytes((1, count)) + run[:2])
            else:
                segments.extend(bytes((count, 1)) + run)
    return struct.pack("<I", len(offsets) + len(segments)) + offsets + segments


def preview_pixels(data, info):
    """解碼項目 10 的第一個影格並輸出 RGB。"""
    previews = [item for item in info["items"] if item["type"] == 10]
    if len(previews) != 1:
        raise ValueError("錶面須有一筆預覽項目")
    preview = previews[0]
    pixels = image_words(data, info, preview)
    # 依社群編輯器的像素解讀規則取出三個 5-bit 色彩通道。
    rgb = bytearray()
    for (color,) in struct.iter_unpack(">H", pixels):
        rgb.extend((((color >> 11) & 31) << 3, ((color >> 6) & 31) << 3, (color & 31) << 3))
    return preview["width"], preview["height"], bytes(rgb)


def png_bytes(w, h, rgb):
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))
    scanlines = b"".join(b"\0" + rgb[y*w*3:(y+1)*w*3] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(scanlines)) + chunk(b"IEND", b""))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.epilog = "解包用 unpack FILE DIRECTORY，回包用 repack DIRECTORY NEW_FILE。"
    mode = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] in ("unpack", "repack") else "inspect"
    p.add_argument("file", type=Path, help="輸入錶面或已解包的目錄")
    if mode == "inspect":
        p.add_argument("--preview", type=Path, help="將內嵌的預覽存成新的 PNG 檔")
        a = p.parse_args()
    else:
        p.prog += " " + mode
        p.add_argument("destination", type=Path, help="新的輸出路徑")
        a = p.parse_args(sys.argv[2:])
    try:
        if mode == "repack":
            data = repack_directory(a.file)
            _write_new(a.destination, data)
            info = {"位元組": len(data), "SHA256": hashlib.sha256(data).hexdigest()}
        else:
            data = _read_file(a.file, MAX_BYTES)
            if mode == "unpack":
                manifest = unpack_directory(data, a.destination)
                info = {"項目數": len(manifest["items"]), "資源數": manifest["resource_count"]}
            else:
                info = inspect(data)
                if a.preview:
                    _write_new(a.preview, png_bytes(*preview_pixels(data, info)))
    except (ValueError, OSError) as e:
        p.error(str(e))
    print(json.dumps(info, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
