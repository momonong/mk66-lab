"""唯讀檢查已核對的 RTL87x3E MCUAPP 映像格式。"""

import argparse
from hashlib import md5, sha256
import json
from pathlib import Path
import re
from struct import Struct, unpack_from
import sys
from typing import BinaryIO


MP_PREFIX_BYTES = 0x200
HEADER_BYTES = 0x400
# 起始特徵取自固定版本的 EVB 範例，其他 MP 變體須另行核對。
EVB_MP_TAG = bytes.fromhex("0100020003020004")
CONTROL = Struct("<HBBHHI")
CTRL_OFFSET = 304
HASH_OFFSET = 272
IMAGE_MAGIC_OFFSET = 352
IMAGE_MAGIC = 0x5A5A12A5
IC_AND_IMAGE_ID = (0x0B, 0x2793)
MP_DIGEST_NAME = re.compile(r"_MP-.*-([0-9a-f]{32})\.bin\Z", re.IGNORECASE)


def _crc16_arc(data: bytes, crc: int = 0) -> int:
    """計算 CRC-16/ARC，可延續前一區塊的結果。"""
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def inspect(source: BinaryIO, *, name: str = "") -> dict:
    """檢查從檔案開頭讀取的內容，失敗時回報 ValueError。"""
    probe = source.read(MP_PREFIX_BYTES + HEADER_BYTES)
    candidates = []
    for offset in (0, MP_PREFIX_BYTES):
        if len(probe) < offset + HEADER_BYTES:
            continue
        control = CONTROL.unpack_from(probe, offset + CTRL_OFFSET)
        magic, = unpack_from("<I", probe, offset + IMAGE_MAGIC_OFFSET)
        if (control[1], control[4]) == IC_AND_IMAGE_ID and magic == IMAGE_MAGIC:
            candidates.append((offset, control))

    if not candidates:
        raise ValueError("不支援或標頭不完整，僅接受已核對格式的 RTL87x3E BB2 MCUAPP")
    if len(candidates) != 1:
        raise ValueError("兩個位置都符合 MCUAPP 標頭特徵，無法唯一定位")
    offset, (crc, ic_type, secure_version, flags, image_id, payload_bytes) = candidates[0]
    if offset and not probe.startswith(EVB_MP_TAG):
        raise ValueError("不支援的 MP 前綴，起始特徵與 SDK EVB 範例不符")
    header_hint = (flags >> 10) & 0xF
    if header_hint not in (0, 1) or flags & 0xC000:
        raise ValueError("不支援的標頭大小或保留旗標")
    if not flags & 0x1 or flags & 0xE:
        raise ValueError("僅支援未加密、不需 boot 搬移的 XIP MCUAPP")
    if not payload_bytes:
        raise ValueError("payload 長度須大於零")

    expected_bytes = offset + HEADER_BYTES + payload_bytes
    coverage_start = offset + CTRL_OFFSET
    crc_coverage_start = coverage_start + 2
    file_hash = sha256(probe)
    image_hash = sha256(probe[coverage_start:])
    computed_crc = _crc16_arc(probe[crc_coverage_start:])
    filename_match = MP_DIGEST_NAME.search(Path(name).name) if offset else None
    filename_digest = filename_match.group(1).lower() if filename_match else None
    file_md5 = md5(probe, usedforsecurity=False) if filename_digest else None
    total_bytes = len(probe)

    while total_bytes <= expected_bytes and (chunk := source.read(128 * 1024)):
        total_bytes += len(chunk)
        file_hash.update(chunk)
        image_hash.update(chunk)
        computed_crc = _crc16_arc(chunk, computed_crc)
        if file_md5 is not None:
            file_md5.update(chunk)
    if total_bytes != expected_bytes:
        raise ValueError(f"檔案長度與標頭宣告的 {expected_bytes} bytes 不符")

    header = probe[offset:offset + HEADER_BYTES]
    expected_sha256 = header[HASH_OFFSET:CTRL_OFFSET].hex()
    computed_sha256 = image_hash.hexdigest()
    if computed_sha256 != expected_sha256:
        raise ValueError("內嵌 SHA-256 與控制標頭起至 payload 結尾的資料不符")
    if file_md5 is not None and file_md5.hexdigest() != filename_digest:
        raise ValueError("完整檔案的 MD5 與 MP 檔名 MD5 不符")

    execution_base, load_src, load_len, image_base = unpack_from("<4I", header, 332)
    rom_abi_uuid = header[316:332]
    flash_layout_units, = unpack_from("<H", header, 350)
    load_dst, = unpack_from("<I", header, 372)
    version, commit_id = unpack_from("<2I", header, 400)
    signature_field = header[16:HASH_OFFSET]
    payload_address = image_base + HEADER_BYTES
    payload_end = payload_address + payload_bytes
    mapping_fits_32_bit = payload_end <= 1 << 32
    execution_in_payload = mapping_fits_32_bit and payload_address <= execution_base < payload_end
    execution_file_offset = offset + HEADER_BYTES + execution_base - payload_address if execution_in_payload else None

    return {
        "format": "RTL87x3E BB2 MCUAPP（含 EVB MP 前綴）" if offset else "RTL87x3E BB2 MCUAPP（裸映像）",
        "bytes": total_bytes,
        "sha256": file_hash.hexdigest(),
        "filename_md5": {
            "stored": filename_digest,
            "matches": True if filename_digest else None,
        },
        "header_offset": offset,
        "header_bytes": HEADER_BYTES,
        "header_size_hint_kib": header_hint,
        "payload_offset": offset + HEADER_BYTES,
        "payload_bytes": payload_bytes,
        "length_matches": True,
        "ic_type": f"0x{ic_type:02x}",
        "image_id": f"0x{image_id:04x}",
        "image_magic": f"0x{IMAGE_MAGIC:08x}",
        "flags": f"0x{flags:04x}",
        "xip": True,
        "boot_integrity_check_flag": bool(flags & 0x200),
        "secure_version": secure_version,
        "version": (
            f"{version & 0xf}.{(version >> 4) & 0xff}."
            f"{(version >> 12) & 0x1ff}.{version >> 21}"
        ),
        "version_commit_id": f"0x{commit_id:08x}",
        "image_base": f"0x{image_base:08x}",
        "execution_base": f"0x{execution_base:08x}",
        "rom_abi": {
            "header_uuid_hex": rom_abi_uuid.hex() if rom_abi_uuid not in (bytes(16), b"\xff" * 16) else None,
            "device_match_verified": False,
        },
        "flash_layout": {
            "header_declared_bytes": flash_layout_units * 4096 if flash_layout_units else None,
            "device_capacity_bytes": None,
        },
        "xip_layout": {
            "payload_address": f"0x{payload_address:08x}",
            "payload_end_exclusive": f"0x{payload_end:08x}",
            "mapping_fits_32_bit": mapping_fits_32_bit,
            "execution_address_in_payload": execution_in_payload,
            "execution_file_offset": execution_file_offset,
        },
        "load_src": f"0x{load_src:08x}",
        "load_bytes": load_len,
        "load_dst": f"0x{load_dst:08x}",
        "crc16": {"stored": f"0x{crc:04x}", "verified": False},
        "crc16_arc_candidate": {
            "algorithm": "CRC-16/ARC",
            "coverage_start": crc_coverage_start,
            "coverage_end_exclusive": total_bytes,
            "computed": f"0x{computed_crc:04x}",
            "matches": computed_crc == crc,
        },
        "embedded_sha256": {
            "coverage_start": coverage_start,
            "coverage_bytes": total_bytes - coverage_start,
            "stored": expected_sha256,
            "computed": computed_sha256,
            "matches": True,
        },
        "signature_field_present": signature_field not in (bytes(256), b"\xff" * 256),
        "signature_verified": False,
        "device_secure_boot": "未知",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        add_help=False,
        usage=argparse.SUPPRESS,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "用法：rtl_image_info.py [-h] 映像檔\n\n"
            "唯讀檢查 RTL87x3E BB2 MCUAPP 的標頭、長度與內嵌 SHA-256，輸出 JSON。\n"
            "僅支援固定 SDK EVB 範例的格式，另列 CRC-16/ARC 候選比對結果。\n"
            "官方 CRC16 規則、簽章與裝置開機狀態仍未驗證。"
        ),
    )
    fields = parser.add_argument_group("參數")
    fields.add_argument("-h", "--help", action="help", help="顯示用法")
    fields.add_argument(
        "image", metavar="映像檔", type=Path,
        help="本機單一映像檔，可含已核對的 512-byte MP 前綴",
    )
    args = parser.parse_args(argv)

    try:
        if not args.image.is_file():
            raise ValueError("請提供本機一般檔案")
        with args.image.open("rb") as source:
            result = inspect(source, name=args.image.name)
    except (OSError, ValueError) as error:
        print(f"檢查失敗：{error}", file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
