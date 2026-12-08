"""將自訂文字與 PNG 圖示做成 240 × 280 離線錶面原型。"""

import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import watchface


WIDTH, HEIGHT = 240, 280
COMPRESSION = 0x02ff0101
TARGET_TYPES = (10, 17)
MAX_DIAL_BYTES = 1024**2
DEFAULT_DIAL_ID = 99999001


def overlay_words(original, overlay):
    edited = bytearray(original)
    for index, (red, green, blue, alpha) in enumerate(struct.iter_unpack("BBBB", overlay)):
        if not alpha:
            continue
        offset = index * 2
        old, = struct.unpack_from(">H", original, offset)
        color = old & 0x20
        for channel, shift in zip((red, green, blue), (11, 6, 0)):
            base = ((old >> shift) & 31) << 3
            mixed = (channel * alpha + base * (255 - alpha) + 127) // 255
            color |= (mixed >> 3) << shift
        struct.pack_into(">H", edited, offset, color)
    return edited


def new_prototype(overlay, dial_id):
    rows = []
    for index, kind in enumerate(TARGET_TYPES):
        fields = (kind, WIDTH, index, HEIGHT, 0, 0, 0, 1, 0, 0, 0)
        rows.append(dict(zip(watchface.ITEM_FIELDS, fields)))
    manifest = {"schema": 1, "dial_id": dial_id, "width": WIDTH, "height": HEIGHT,
                "compression": COMPRESSION, "extra": 0xffffff02, "resource_count": 2, "items": rows}
    words = overlay_words(bytes(WIDTH * HEIGHT * 2), overlay)
    frame = watchface.rle_frame(WIDTH, HEIGHT, words)
    return manifest, b"", [frame, frame]


def edit_template(template, overlay):
    info = watchface.inspect(template)
    manifest, padding, resources = watchface.unpack(template)
    if (manifest["width"], manifest["height"], manifest["compression"]) != (WIDTH, HEIGHT, COMPRESSION):
        raise ValueError("範本須為 240 × 280 且採用已核對的 RLE 格式")
    counts = Counter(row["resource"] for row in manifest["items"])
    for kind in TARGET_TYPES:
        candidates = [i for i, row in enumerate(manifest["items"]) if row["type"] == kind]
        if len(candidates) != 1:
            raise ValueError(f"範本須有一筆 type {kind} 的影像")
        index = candidates[0]
        row = manifest["items"][index]
        resource = row["resource"]
        if ((row["width"], row["height"], row["x"], row["y"], row["count"]) != (WIDTH, HEIGHT, 0, 0, 1)
                or counts[resource] != 1):
            raise ValueError(f"type {kind} 須為獨立的全尺寸單影格")
        block = resources[resource]
        if len(block) < 4 or struct.unpack_from("<I", block)[0] != len(block) - 4:
            raise ValueError(f"type {kind} 的完整資源邊界未確認")
        words = watchface.image_words(template, info, info["items"][index], validate_layout=True)
        edited = overlay_words(words, overlay)
        resources[resource] = watchface.rle_frame(WIDTH, HEIGHT, edited)
    return manifest, padding, resources


def build(overlay, *, template=None, dial_id=None):
    """合成新原型或在相容範本的背景與預覽上各自疊圖。"""
    if len(overlay) != WIDTH * HEIGHT * 4:
        raise ValueError("疊圖須為 240 × 280 的 RGBA 像素")
    if template is None:
        manifest, padding, resources = new_prototype(overlay, DEFAULT_DIAL_ID)
    else:
        manifest, padding, resources = edit_template(template, overlay)
    if dial_id is not None:
        manifest["dial_id"] = dial_id
    data = watchface.repack(manifest, padding, resources)
    if len(data) > MAX_DIAL_BYTES:
        raise ValueError("生成結果超過實錶回報的單一錶面 1 MiB 上限")
    return data


def position(value):
    try:
        x, y = map(int, value.split(","))
    except ValueError:
        raise argparse.ArgumentTypeError("位置須以 x,y 表示") from None
    if not (0 <= x < WIDTH and 0 <= y < HEIGHT):
        raise argparse.ArgumentTypeError("指定位置超出 240 × 280 畫布")
    return x, y


def render(args):
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        raise ValueError("文字與 PNG 繪製需要已安裝 Pillow 的本機 Python") from None
    canvas = Image.new("RGBA", (WIDTH, HEIGHT))
    if args.icon:
        encoded = watchface._read_file(args.icon, watchface.MAX_BYTES)
        with Image.open(BytesIO(encoded), formats=["PNG"]) as icon:
            x, y = args.icon_at
            if x < 0 or y < 0 or x + icon.width > WIDTH or y + icon.height > HEIGHT:
                raise ValueError("圖示超出畫布")
            canvas.alpha_composite(icon.convert("RGBA"), (x, y))
    if args.text:
        if len(args.text) > 128 or any(ord(char) < 32 for char in args.text):
            raise ValueError("請使用 128 字元以內的單行文字")
        if args.font is None and not args.text.isascii():
            raise ValueError("中文等非 ASCII 文字請用 --font 指定含對應字形的本機字型")
        font = (ImageFont.truetype(str(args.font), args.text_size) if args.font
                else ImageFont.load_default(size=args.text_size))
        layer = Image.new("RGBA", (WIDTH, HEIGHT))
        draw = ImageDraw.Draw(layer)
        left, top, right, bottom = draw.textbbox(args.text_at, args.text, font=font)
        if left < 0 or top < 0 or right > WIDTH or bottom > HEIGHT:
            raise ValueError("文字超出畫布，請調整位置、字級或文字")
        draw.text(args.text_at, args.text, fill=args.text_color, font=font)
        canvas.alpha_composite(layer)
    return canvas.tobytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="新的錶面 BIN 路徑")
    parser.add_argument("--template", type=Path, help="可選的 240 × 280 相容範本")
    parser.add_argument("--dial-id", type=int, help="本機原型的錶面 ID")
    parser.add_argument("--text", help="單行自訂文字")
    parser.add_argument("--font", type=Path, help="本機字型路徑（TTF、OTF 或 TTC）")
    parser.add_argument("--text-size", type=int, default=24, choices=range(8, 81), metavar="8..80")
    parser.add_argument("--text-at", type=position, default=(16, 205), help="文字位置 x,y")
    parser.add_argument("--text-color", default="#f8f8f8", help="文字色彩（十六進位）")
    parser.add_argument("--icon", type=Path, help="本機 PNG 圖示")
    parser.add_argument("--icon-at", type=position, default=(16, 155), help="圖示位置 x,y")
    args = parser.parse_args()
    if not (args.text or args.icon):
        parser.error("請指定文字或 PNG 圖示")
    try:
        template = watchface._read_file(args.template, watchface.MAX_BYTES) if args.template else None
        data = build(render(args), template=template, dial_id=args.dial_id)
        watchface._write_new(args.output, data)
    except (OSError, TypeError, ValueError) as exc:
        print(f"無法生成錶面。{exc}", file=sys.stderr)
        return 2
    print(json.dumps(watchface.inspect(data), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
