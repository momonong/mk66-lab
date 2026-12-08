from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

from scripts import watch_ctl as ctl


PIXEL = 'pixel-test device usb:1-3 product:raven model:Pixel_6_Pro device:raven transport_id:5'


class WatchControlTests(unittest.TestCase):
    def test_only_authorized_usb_pixel_is_selected(self):
        rows = ctl.parse_devices('List of devices attached\n' + PIXEL + '\n'
                                 'wireless-test device model:Pixel_6_Pro device:raven transport_id:8\n'
                                 'other-test unauthorized usb:3-1 transport_id:9\n')
        self.assertEqual(ctl.select_pixel(rows).serial, 'pixel-test')
        report = ctl.inventory(rows)
        self.assertEqual(report['USB 未授權數'], 1)
        self.assertNotIn('pixel-test', str(report))

    def test_wrong_or_ambiguous_usb_target_never_opens_bridge(self):
        rows = ctl.parse_devices('List of devices attached\n' + PIXEL + '\n' + PIXEL.replace('pixel-test', 'second-test'))
        with self.assertRaisesRegex(ValueError, '唯一'):
            ctl.select_pixel(rows)
        for state in ('offline', 'unauthorized'):
            rows = ctl.parse_devices('List of devices attached\n' + PIXEL.replace(' device ', f' {state} '))
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, '授權'):
                ctl.select_pixel(rows)
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, 'List of devices attached\n', ''))
        with patch.object(ctl, 'Pixel6Bridge') as bridge:
            with self.assertRaisesRegex(ValueError, 'USB'):
                ctl.execute('adb', 'vibrate', None, Path('未讀取'), run=runner)
            bridge.assert_not_called()
        self.assertEqual(runner.call_args.args[0], ['adb', 'devices', '-l'])

    def test_firmware_command_uses_locked_usb_transport_and_existing_encoder(self):
        result = subprocess.CompletedProcess([], 0, 'List of devices attached\n' + PIXEL, '')
        runner = Mock(return_value=result)
        with tempfile.TemporaryDirectory() as folder:
            peer_file = Path(folder, 'peer')
            peer_file.write_text('02:00:00:00:00:01')
            with patch.object(ctl, 'Pixel6Bridge') as bridge:
                bridge.return_value.output = Path(folder)
                bridge.return_value.write.return_value = {'visible_values': {'33F2': ['刊載值']}}
                report = ctl.execute('adb', 'query', 'firmware', peer_file, run=runner, sessions=Path(folder))
            self.assertTrue(Path(folder, 'result.json').is_file())
        bridge.assert_called_once()
        self.assertEqual(bridge.call_args.args[0:3], ('adb', ctl.Device('pixel-test', 'device', 'usb', 'raven', 5),
                                                      '02:00:00:00:00:01'))
        bridge.return_value.write.assert_called_once_with(b'\xa1')
        self.assertEqual(report['畫面欄位'], {'33F2': ['刊載值']})

    def test_viewport_checks_rotation_bounds_package_and_android_override(self):
        self.assertEqual(ctl.display_size(b'Physical size: 1440x3120\nOverride size: 1080x2340\n'), (1080, 2340))
        with tempfile.TemporaryDirectory() as folder:
            device = ctl.Device('pixel-test', 'device', 'usb', 'raven', 5)
            bridge = ctl.Pixel6Bridge('adb', device, '02:00:00:00:00:01', Path(folder, 'session'))
            self.assertEqual(bridge.adb, ['adb', '-t', '5'])
            bridge.size = (1080, 2340)
            bridge.run = Mock()
            node = ET.fromstring('<node package="no.nordicsemi.android.mcp" bounds="[1010,2100][1080,2200]"/>')
            bridge.tap(node)
            bridge.run.assert_called_once_with('shell', 'input', 'tap', '1045', '2150')
            node.set('bounds', '[1010,2100][1081,2200]')
            with self.assertRaisesRegex(RuntimeError, '邊界'):
                bridge.tap(node)
            with patch.object(ctl.Bridge, 'snapshot', return_value=ET.fromstring('<hierarchy rotation="1" />')):
                with self.assertRaisesRegex(RuntimeError, '直向'):
                    bridge.snapshot('模擬')
