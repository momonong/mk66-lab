"""唯讀核對 RTL87x3E BB2 MCUAPP 的格式規則和已知分區邊界。"""

import argparse
import json
from pathlib import Path
import sys

from scripts.rtl_image_info import inspect


def check(source, *, name="", region=None):
    """從已支援的 SDK 映像抽取可獨立核驗的規則。分區採半開區間。"""
    if region is not None and not 0 <= region[0] < region[1] <= 1 << 32:
        raise ValueError("應用程式分區須為有效的 32-bit 半開位址範圍")
    image = inspect(source, name=name)
    start = int(image["image_base"], 16)
    end = int(image["xip_layout"]["payload_end_exclusive"], 16)
    flash_bytes = image["flash_layout"]["header_declared_bytes"]
    rules = {
        "檔案長度與標頭相符": image["length_matches"],
        "內嵌 SHA-256 相符": image["embedded_sha256"]["matches"],
        "映射範圍符合 32-bit 位址": image["xip_layout"]["mapping_fits_32_bit"],
        "入口落在映射內容範圍": image["xip_layout"]["execution_address_in_payload"],
        "Flash 版面宣告容得下完整映像": end - start <= flash_bytes if flash_bytes else None,
        "應用程式分區容得下完整映像": region[0] <= start < end <= region[1] if region else None,
    }
    return {
        "映像格式": image["format"], "格式規則通過": all(rule is not False for rule in rules.values()),
        "規則": rules, "映像檔位元組": image["bytes"], "映像 SHA-256": image["sha256"],
        "XIP": image["xip_layout"], "提供的分區範圍": [hex(addr) for addr in region] if region else None,
        "Flash 版面宣告位元組": flash_bytes, "ROM UUID": image["rom_abi"]["header_uuid_hex"],
        "已確認目標 ROM 相符": image["rom_abi"]["device_match_verified"],
        "CRC16 樣本候選吻合": image["crc16_arc_candidate"]["matches"],
        "簽章欄有資料": image["signature_field_present"], "簽章已驗證": image["signature_verified"],
        "實錶可開機": "未知",
    }


def address(value):
    try:
        return int(value, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("請提供十進位或帶 0x 前綴的位址") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, metavar="映像檔")
    parser.add_argument("--app-region", nargs=2, type=address, metavar=("起點", "上界"),
                        help="可選的可信同板應用程式分區範圍，上界不含。")
    args = parser.parse_args()
    try:
        with args.input.open("rb") as source:
            report = check(source, name=args.input.name, region=args.app_region)
    except (OSError, ValueError) as error:
        print(f"檢查失敗：{error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["格式規則通過"] else 1


if __name__ == "__main__":
    sys.exit(main())
