import unittest
import xml.etree.ElementTree as ET
import json
from pathlib import Path
import tempfile
from unittest.mock import Mock

from nrf_bridge import Bridge, PREFIX, sensor_test


class BridgeGuardTests(unittest.TestCase):
    def setUp(self):
        # No ADB/device action needed for target identity tests.
        self.bridge = object.__new__(Bridge)
        self.bridge.address = "AA:BB:CC:DD:EE:FF"

    def screen(self, selected="true", address="AA:BB:CC:DD:EE:FF", state="CONNECTED"):
        return ET.fromstring(f'<hierarchy><node selected="{selected}"><node text="{address}" /></node>'
                             f'<node resource-id="{PREFIX}connection_state" text="{state}" /></hierarchy>')

    def test_matching_selected_connected_watch(self):
        self.bridge.connected(self.screen())

    def test_other_tab_device_or_disconnected_is_rejected(self):
        for screen in (self.screen(selected="false"), self.screen(address="OTHER"), self.screen(state="DISCONNECTED")):
            with self.assertRaises(RuntimeError):
                self.bridge.connected(screen)

    def test_duplicate_identity_is_rejected(self):
        root = self.screen()
        ET.SubElement(root, "node", text=self.bridge.address)
        with self.assertRaises(RuntimeError):
            self.bridge.connected(root)

    def test_sensor_error_still_attempts_stop_and_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = Mock(output=Path(directory))
            bridge.write.side_effect = [RuntimeError("start outcome unknown"), {"sent_hex": "E500"}]
            with self.assertRaisesRegex(RuntimeError, "start outcome unknown"):
                sensor_test(bridge, "heart-rate", 5)
            self.assertEqual(bridge.write.call_args_list[-1].args, (bytes.fromhex("e500"),))
            result = json.loads((bridge.output / "sensor-result.json").read_text())
            self.assertEqual(result["stop"]["sent_hex"], "E500")
            self.assertIsNone(result["stop_confirmed"])

    def test_sensor_probe_rejects_unbounded_duration_before_io(self):
        bridge = Mock()
        with self.assertRaises(ValueError):
            sensor_test(bridge, "oxygen", 3600)
        bridge.write.assert_not_called()
