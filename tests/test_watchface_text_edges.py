from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from scripts.build_watchface import HEIGHT, WIDTH, build, render
from scripts.watchface_preflight import inspect_dial


NOMINAL_CJK_FONT = Path('/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc')


class WatchfaceTextEdges(unittest.TestCase):
    def setUp(self):
        try:
            from PIL import Image, ImageDraw, ImageFont
        except ImportError:
            self.skipTest('本環境未安裝 Pillow')
        self.Image, self.ImageDraw, self.ImageFont = Image, ImageDraw, ImageFont

    def test_traditional_chinese_text_can_touch_right_and_bottom_but_not_cross(self):
        if not NOMINAL_CJK_FONT.is_file():
            self.skipTest('未安裝可重現的 Noto Sans CJK 字型')
        font = self.ImageFont.truetype(str(NOMINAL_CJK_FONT), 28)
        draw = self.ImageDraw.Draw(self.Image.new('RGBA', (WIDTH, HEIGHT)))
        for text in ('錶面', '繁體文字'):
            with self.subTest(text=text):
                _, _, right, bottom = draw.textbbox((0, 0), text, font=font)
                x, y = WIDTH - right, HEIGHT - bottom
                args = SimpleNamespace(icon=None, text=text, font=NOMINAL_CJK_FONT, text_at=(x, y),
                                       text_size=28, text_color='#f8f8f8')
                overlay = render(args)
                self.assertTrue(any(overlay[3::4]))
                self.assertEqual(inspect_dial(build(overlay))['畫布'], [WIDTH, HEIGHT])
                for point in ((x + 1, y), (x, y + 1)):
                    args.text_at = point
                    with self.assertRaisesRegex(ValueError, '文字超出畫布'):
                        render(args)

    def test_icon_programmatic_position_cannot_silently_clip(self):
        with TemporaryDirectory() as folder:
            icon = Path(folder, 'icon.png')
            self.Image.new('RGBA', (2, 2), '#ff0000').save(icon)
            args = SimpleNamespace(icon=icon, icon_at=(WIDTH - 2, HEIGHT - 2), text=None)
            self.assertEqual(sum(alpha != 0 for alpha in render(args)[3::4]), 4)
            for point in ((-1, 0), (0, -1), (WIDTH - 1, HEIGHT - 2), (WIDTH - 2, HEIGHT - 1)):
                args.icon_at = point
                with self.subTest(point=point), self.assertRaisesRegex(ValueError, '圖示超出畫布'):
                    render(args)
