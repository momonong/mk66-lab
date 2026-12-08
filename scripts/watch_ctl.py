"""在 Linux 盤點 Pixel 6 Pro USB 偵錯狀態，或透過 nRF Connect 操作 MK66。"""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from mk66 import notification_packets
from nrf_bridge import Bridge, PREFIX, QUERIES


ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / ".local/incoming/.peer"
QUERIES_FOR_MK66 = ("firmware", "battery", "dial-info")
WATCH_ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)


@dataclass(frozen=True)
class Device:
    serial: str
    state: str
    transport: str
    model: str
    transport_id: int | None


def parse_devices(output):
    devices = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 2 or line.startswith(("List of devices attached", "*")):
            continue
        serial, state, *values = fields
        if state == "no" and values[:1] == ["permissions"]:
            state = "no permissions"
        properties = dict(value.split(":", 1) for value in values if ":" in value)
        identifier = properties.get("transport_id", "")
        model = properties.get("device") or properties.get("product") or properties.get("model", "")
        transport = "usb" if "usb" in properties else "未知"
        devices.append(Device(serial, state, transport, model, int(identifier) if identifier.isdecimal() else None))
    return devices


def select_pixel(devices):
    pixels = [device for device in devices if device.transport == "usb"
              and device.model.casefold() in {"raven", "pixel_6_pro"}]
    if len(pixels) != 1:
        raise ValueError("ADB 未能辨識唯一一台 USB Pixel 6 Pro")
    pixel = pixels[0]
    if pixel.state != "device" or pixel.transport_id is None:
        raise ValueError("USB Pixel 6 Pro 目前未取得可使用的 ADB 授權與連線")
    return pixel


def inventory(devices):
    try:
        select_pixel(devices)
    except ValueError as exc:
        summary = str(exc)
        ready = False
    else:
        summary = "已辨識並授權 USB Pixel 6 Pro"
        ready = True
    usb_devices = [device for device in devices if device.transport == "usb"]
    return {"ADB 列舉數": len(devices), "USB 裝置數": len(usb_devices),
            "USB 未授權數": sum(device.state == "unauthorized" for device in usb_devices),
            "USB 離線數": sum(device.state == "offline" for device in usb_devices),
            "USB 權限不足數": sum(device.state == "no permissions" for device in usb_devices),
            "Pixel 6 Pro 可使用": ready, "狀態": summary}


def display_size(output):
    lines = output.decode().splitlines()
    for label in ("Override", "Physical"):
        sizes = [match for line in lines if (match := re.fullmatch(fr"{label} size: (\d+)x(\d+)", line.strip()))]
        if len(sizes) == 1:
            w, h = map(int, sizes[0].groups())
            if 0 < w < h <= 8192:
                return w, h
        if sizes:
            break
    raise RuntimeError("無法確認 Pixel 6 Pro 的有效直向畫面大小")


class Pixel6Bridge(Bridge):
    def __init__(self, adb, device, address, output):
        super().__init__(adb, device.serial, address, output)
        self.adb = [adb, "-t", str(device.transport_id)]
        self.size = None

    def run(self, *args):
        return subprocess.check_output([*self.adb, *args], timeout=30, stderr=subprocess.PIPE)

    def snapshot(self, label):
        root = super().snapshot(label)
        if root.get("rotation") != "0":
            raise RuntimeError("請以直向畫面執行橋接")
        self.size = display_size(self.run("shell", "wm", "size"))
        return root

    def tap(self, node):
        bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if not bounds or self.size is None or node.get("package") != PREFIX.split(":", 1)[0]:
            raise RuntimeError("無法核對 nRF Connect 控制項的畫面邊界")
        x, y, right, bottom = map(int, bounds.groups())
        w, h = self.size
        if not (0 <= x < right <= w and 0 <= y < bottom <= h):
            raise RuntimeError("nRF Connect 控制項超出 Pixel 6 Pro 的畫面邊界")
        self.run("shell", "input", "tap", str((x + right) // 2), str((y + bottom) // 2))


def execute(adb, operation, argument, peer_file, *, run=subprocess.run, sessions=ROOT / ".local/watch-ctl"):
    result = run([adb, "devices", "-l"], capture_output=True, text=True, timeout=10, check=True)
    devices = parse_devices(result.stdout)
    if operation == "status":
        return inventory(devices)
    device = select_pixel(devices)
    address = peer_file.read_text().strip()
    if not WATCH_ADDRESS.fullmatch(address):
        raise ValueError("本機手錶位址檔格式無效")

    sessions.mkdir(parents=True, exist_ok=True)
    session = Path(tempfile.mkdtemp(prefix="pixel6-", dir=sessions))
    bridge = Pixel6Bridge(adb, device, address, session / "nrf")
    if operation == "snapshot":
        root = bridge.snapshot("initial")
        bridge.connected(root)
        outcomes = [{"visible_values": bridge.values(root)}]
    else:
        if operation == "query" and argument in QUERIES_FOR_MK66:
            packets = [bytes.fromhex(QUERIES[argument])]
        elif operation == "text":
            packets = notification_packets(argument)
        elif operation == "vibrate":
            packets = [bytes.fromhex("ab00000001010000")]
        else:
            raise ValueError("未知橋接操作")
        outcomes = [bridge.write(packet) for packet in packets]
    receipt = {"操作": operation, "畫面欄位": outcomes[-1]["visible_values"], "已提交封包 Hex": [
        item["sent_hex"] for item in outcomes if "sent_hex" in item
    ], "回應驗證": "畫面值可能來自快取。需對照新封包或實錶效果。"}
    (bridge.output / "result.json").write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")
    return {**receipt, "本機紀錄": str(bridge.output / "result.json")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default=os.environ.get("ADB") or shutil.which("adb") or str(ROOT / ".local/adb-runtime/adb"))
    parser.add_argument("--peer-file", type=Path, default=PEER)
    commands = parser.add_subparsers(dest="operation")
    commands.add_parser("status", help="列出 USB 授權狀態，省略命令時亦執行此項")
    commands.add_parser("snapshot", help="核對 nRF Connect 目前選中的手錶")
    commands.add_parser("query", help="送出已確認的查詢").add_argument("argument", choices=QUERIES_FOR_MK66)
    commands.add_parser("text", help="送出一般文字通知").add_argument("argument")
    commands.add_parser("vibrate", help="送出一次已驗證的震動指令")
    args = parser.parse_args()
    try:
        report = execute(args.adb, args.operation or "status", getattr(args, "argument", None), args.peer_file)
    except (subprocess.SubprocessError, OSError):
        print(json.dumps({"狀態": "ADB 執行失敗或逾時，請核對工具路徑及 USB 偵錯狀態。"}, ensure_ascii=False))
        return 2
    except (RuntimeError, ValueError) as error:
        print(json.dumps({"狀態": "橋接操作未完成", "原因": str(error)}, ensure_ascii=False))
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
