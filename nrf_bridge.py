"""Bounded ADB adapter for an already-connected MK66 in nRF Connect.

No pairing, firmware upload, arbitrary writes, or background monitoring.
Every command verifies the visible target and stores evidence under .local/.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from mk66 import notification_packets

PREFIX = "no.nordicsemi.android.mcp:id/"
QUERIES = {"firmware": "a1", "battery": "a2", "content-push": "bb",
           "dial-info": "2601", "dial-list": "2609", "ui-version": "cd01",
           "dsp-version": "a101", "interface-list": "f9aa", "language-list": "afaa",
           "sport-status": "fdaa", "oxygen-status": "34aa", "step-sleep-status": "aa",
           "quick-switch-list": "be01", "quick-switch-status": "be02"}
READABLE = {"33F1", "34F1", "6001", "6101", "FFF1", "FFF3", "FFE0", "FFF4", "2A19"}
SENSORS = {"heart-rate": ("e511", "e500"), "oxygen": ("3411", "3400")}


class Bridge:
    def __init__(self, adb, serial, address, output):
        self.adb = [adb, "-s", serial]
        self.address = address.upper()
        self.output = Path(output)
        self.output.mkdir(parents=True, exist_ok=False)
        self.counter = 0

    def run(self, *args):
        return subprocess.check_output(self.adb + list(args), timeout=30)

    def snapshot(self, label):
        s = self.run("exec-out", "uiautomator", "dump", "/dev/tty").decode()
        start, end = s.find("<?xml"), s.rfind("</hierarchy>")
        if start < 0 or end < 0:
            raise RuntimeError("No complete UI XML returned")
        s = s[start:end + len("</hierarchy>")]
        root = ET.fromstring(s)
        # Save only nRF screens, never unrelated phone UI.
        if not any(n.get("package") == "no.nordicsemi.android.mcp" for n in root.iter("node")):
            raise RuntimeError("nRF Connect is not visible")
        self.counter += 1
        (self.output / f"{self.counter:03d}-{label}.xml").write_text(s)
        return root

    def connected(self, root):
        nodes = list(root.iter("node"))
        if not any(n.get("resource-id") == PREFIX + "connection_state" and n.get("text") == "CONNECTED" for n in nodes):
            raise RuntimeError("Device not connected on current nRF screen")
        addresses = [n for n in nodes if n.get("text", "").upper() == self.address]
        if len(addresses) != 1:
            raise RuntimeError("Expected watch address not visible exactly once")
        parents = {child: parent for parent in root.iter() for child in parent}
        n = addresses[0]
        while n in parents and n.get("selected") != "true":
            n = parents[n]
        if n.get("selected") != "true":
            raise RuntimeError("Expected watch tab is not selected")

    @staticmethod
    def one(root, rid):
        nodes = [n for n in root.iter("node") if n.get("resource-id") == rid]
        if len(nodes) != 1:
            raise RuntimeError(f"UI selector is missing or ambiguous: {rid}")
        return nodes[0]

    def tap(self, node):
        x, y, xx, yy = map(int, re.findall(r"\d+", node.get("bounds", "")))
        if not (0 <= x < xx <= 1008 and 110 <= y < yy <= 1900):
            raise RuntimeError("Control outside validated Pixel 8 Pro visible area")
        self.run("shell", "input", "tap", str((x + xx) // 2), str((y + yy) // 2))

    def characteristic_action(self, root, uuid, action):
        rows = [n for n in root.iter("node") if any(c.get("text") == f"UUID: 0x{uuid}" for c in n)]
        if len(rows) != 1:
            raise RuntimeError(f"Expand service and make {uuid} visible first")
        buttons = [n for n in rows[0].iter("node") if n.get("content-desc") == action]
        if len(buttons) != 1:
            raise RuntimeError(f"{action} unavailable for {uuid}")
        self.tap(buttons[0])

    @staticmethod
    def values(root):
        parents = {child: parent for parent in root.iter() for child in parent}
        result = {}
        for n in root.iter("node"):
            uuids = [c.get("text") for c in n if c.get("resource-id") == PREFIX + "uuid"]
            if len(uuids) == 1 and uuids[0].startswith("UUID: 0x"):
                values = [x.get("text") for x in parents[n].iter("node") if x.get("resource-id") == PREFIX + "value"]
                if values:
                    result[uuids[0][8:]] = values
        return result

    def write(self, value):
        root = self.snapshot("before-write")
        self.connected(root)
        # Responses must be subscribed; don't silently send into an unobserved link.
        rows = [n for n in root.iter("node") if any(c.get("text") == "UUID: 0x33F2" for c in n)]
        if len(rows) != 1 or not any(n.get("resource-id") == PREFIX + "action_stop_notifications" for n in rows[0].iter("node")):
            raise RuntimeError("Enable 33F2 notifications and keep it visible first")
        self.characteristic_action(root, "33F1", "Write")
        root = self.snapshot("write-dialog")
        if not any(n.get("text") == "BYTE ARRAY" for n in root.iter("node")):
            raise RuntimeError("Write dialog must be in BYTE ARRAY mode")
        field = self.one(root, PREFIX + "value")
        old = field.get("text", "")
        self.tap(field)
        self.run("shell", "input", "keyevent", "123")
        if old and old != "New value":
            self.run("shell", "input", "keyevent", *(["67"] * len(old)))
        hex_value = value.hex().upper()
        self.run("shell", "input", "text", hex_value)
        self.run("shell", "input", "keyevent", "4")
        root = self.snapshot("ready")
        if self.one(root, PREFIX + "value").get("text", "").replace(" ", "").upper() != hex_value:
            raise RuntimeError("Payload verification failed; nothing sent")
        button = self.one(root, "android:id/button1")
        if button.get("text") != "SEND":
            raise RuntimeError("Unexpected submit button")
        self.tap(button)
        root = self.snapshot("after-write")
        self.connected(root)
        return {"sent_hex": hex_value, "visible_values": self.values(root),
                "note": "Visible values can be cached. Correlate response opcode and BLE log; not proof of physical effect."}


def sensor_test(bridge, sensor, seconds):
    """Bounded start/observe/stop probe; preserve partial results on failure.

Reads the last visible notification, not every BLE sample. This cannot measure
sampling rate. A stop failure is propagated and explicitly recorded.
"""
    if sensor not in SENSORS or not 5 <= seconds <= 60:
        raise ValueError("Use a known sensor and 5..60 observation seconds")
    start, stop = SENSORS[sensor]
    result = {"sensor": sensor, "observation_seconds": seconds, "snapshots": [],
              "stop_confirmed": None, "stop_note": "Not inferred automatically. Requires matching response, not merely successful UI submission."}
    try:
        result["start"] = bridge.write(bytes.fromhex(start))
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            root = bridge.snapshot("sensor-observe")
            bridge.connected(root)
            result["snapshots"].append({"time_utc": datetime.now(timezone.utc).isoformat(),
                                        "visible_values": bridge.values(root)})
            time.sleep(min(3, max(0, deadline - time.monotonic())))
    finally:
        try:
            result["stop"] = bridge.write(bytes.fromhex(stop))
        except Exception as exc:
            result["stop_error"] = str(exc)
            raise
        finally:
            (bridge.output / "sensor-result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--adb", default=os.environ.get("ADB", "adb"))
    p.add_argument("--serial", required=True)
    p.add_argument("--watch-address", required=True)
    p.add_argument("--output", default=".local/sessions/" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ"))
    sub = p.add_subparsers(dest="op", required=True)
    sub.add_parser("snapshot")
    sub.add_parser("read").add_argument("uuid", choices=sorted(READABLE))
    sub.add_parser("query").add_argument("name", choices=sorted(QUERIES))
    sub.add_parser("text").add_argument("message")
    sub.add_parser("vibrate")
    sensor = sub.add_parser("sensor-test")
    sensor.add_argument("sensor", choices=sorted(SENSORS))
    sensor.add_argument("--seconds", type=int, choices=range(5, 61), default=15, metavar="5..60")
    a = p.parse_args()
    b = Bridge(a.adb, a.serial, a.watch_address, a.output)
    if a.op == "sensor-test":
        result = sensor_test(b, a.sensor, a.seconds)
    elif a.op in ("snapshot", "read"):
        root = b.snapshot("initial")
        b.connected(root)
        if a.op == "read":
            b.characteristic_action(root, a.uuid, "Read")
            root = b.snapshot("read-result")
        result = {"visible_values": b.values(root)}
    else:
        if a.op == "query":
            packets = [bytes.fromhex(QUERIES[a.name])]
        elif a.op == "text":
            packets = notification_packets(a.message)
        else:
            packets = [bytes.fromhex("ab00000001010000")]
        result = {"operations": [b.write(value) for value in packets]}
    (b.output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
