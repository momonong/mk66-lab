"""在 Linux 上以未配對的 BLE 連線核對 MK66 韌體查詢與通知。"""

import argparse
import asyncio
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import tempfile
from time import monotonic
from traceback import extract_tb
from zoneinfo import ZoneInfo


ROOT = Path(__file__).resolve().parents[1]
PEER_FILE = ROOT / ".local/incoming/.peer"
OUTPUT = ROOT / "evidence/desktop_gasp_test_result.json"
ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)
BASE = "0000{}-0000-1000-8000-00805f9b34fb"
SERVICE = BASE.format("55ff")
WRITE_HANDLE, NOTIFY_HANDLE = 0x0012, 0x0014
SCAN_SECONDS, CONNECT_SECONDS, NOTIFICATION_SECONDS = 5, 12, 3
RETRIES, RETRY_DELAY = 3, 2


class CheckFailed(Exception):
    """本次寫入所需的裝置條件尚未確認。"""


def diagnostic(error):
    detail = ADDRESS.sub("<裝置位址>", str(error))
    detail = re.sub(r"dev_(?:[0-9a-f]{2}_){5}[0-9a-f]{2}", "<裝置路徑>", detail, flags=re.IGNORECASE)
    diagnostic_data = {"類型": type(error).__name__, "底層訊息": detail[:240]}
    chain = []
    seen = set()
    current = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        frames = extract_tb(current.__traceback__)
        if not chain and frames:
            location = frames[-1]
            diagnostic_data["位置"] = f"{Path(location.filename).name}:{location.lineno}"
        chain.append({"類型": type(current).__name__, "函式位置": [
            f"{Path(frame.filename).name}:{frame.lineno} {frame.name}" for frame in frames[-8:]
        ]})
        # asyncio 的 TimeoutError 通常只標示計時器。保留取消當下的函式，定位實際等待的操作。
        current = current.__cause__ or current.__context__
    diagnostic_data["例外呼叫堆疊"] = chain
    return diagnostic_data


def select_watch(advertisements):
    candidates = [device for device, ad in advertisements.values()
                  if "mk66" in (ad.local_name or device.name or "").casefold()]
    if len(candidates) != 1:
        raise CheckFailed("掃描結果未能唯一判定 MK66")
    return candidates[0]


def status_at(path):
    state = {}
    for prop, label in (("Paired", "已配對"), ("Bonded", "已綁定"), ("Connected", "已連線")):
        result = subprocess.run(
            ["busctl", "--system", "get-property", "org.bluez", path, "org.bluez.Device1", prop],
            capture_output=True, text=True, timeout=3, check=False,
        )
        value = result.stdout.strip() if result.returncode == 0 else ""
        state[label] = {"b true": True, "b false": False}.get(value)
    return state


def verify_unbonded(state):
    if any(state[field] is not False for field in ("已配對", "已綁定")):
        raise CheckFailed("BlueZ 未確認目標錶同時處於未配對和未綁定狀態")


def check_characteristics(services, outcome):
    targets = services.get_characteristic(WRITE_HANDLE), services.get_characteristic(NOTIFY_HANDLE)
    outcome["實際特徵"] = [
        {"要求 Handle": f"0x{handle:04x}", "UUID": char.uuid, "服務 UUID": char.service_uuid,
         "屬性": list(char.properties)} if char else {"要求 Handle": f"0x{handle:04x}", "存在": False}
        for handle, char in zip((WRITE_HANDLE, NOTIFY_HANDLE), targets)
    ]
    for char, uuid, flag in zip(targets, ("33f1", "33f2"), ("write", "notify")):
        if not char or char.uuid != BASE.format(uuid) or char.service_uuid != SERVICE or flag not in char.properties:
            raise CheckFailed("本次探索的 Handle 未對上已確認的 MK66 查詢及通知特徵")
    return targets


def retryable_connection(error):
    detail = str(error).casefold()
    return isinstance(error, TimeoutError) or (detail.startswith("device ") and detail.endswith(" not found")) or any(
        marker in detail for marker in ("inprogress", "in progress", "busy", "timed out",
                                        "le-connection-abort-by-local")
    )


async def probe(client, path, outcome):
    outcome["階段"] = "核對 GATT 特徵"
    writer, notifier = check_characteristics(client.services, outcome)
    outcome["寫入前狀態"] = status_at(path)
    verify_unbonded(outcome["寫入前狀態"])
    sent = None
    received = asyncio.Event()

    def callback(sender, payload):
        now = monotonic()
        if sent is None or sender.handle != NOTIFY_HANDLE or now - sent > NOTIFICATION_SECONDS:
            return
        packet = {"Handle": f"0x{sender.handle:04x}", "長度": len(payload), "Hex": payload.hex(),
                  "距寫入開始毫秒": round((now - sent) * 1000, 3)}
        if len(outcome["通知"]) < 32:
            outcome["通知"].append(packet)
        if len(payload) == 2 and "兩位元組通知" not in outcome:
            outcome["兩位元組通知"] = packet
            received.set()

    outcome["階段"] = "訂閱通知"
    await asyncio.wait_for(client.start_notify(notifier, callback), CONNECT_SECONDS)
    outcome["已訂閱"] = True
    try:
        outcome["階段"] = "寫入韌體查詢"
        sent = monotonic()
        outcome["已嘗試寫入"] = True
        await asyncio.wait_for(client.write_gatt_char(writer, b"\xa1", response=True), CONNECT_SECONDS)
        outcome["寫入已回覆"] = True
        outcome["寫入回覆毫秒"] = round((monotonic() - sent) * 1000, 3)
        outcome["階段"] = "等待通知"
        remaining = max(0, sent + NOTIFICATION_SECONDS - monotonic())
        if not received.is_set() and remaining:
            try:
                await asyncio.wait_for(received.wait(), remaining)
            except TimeoutError:
                pass
        outcome["寫入後狀態"] = status_at(path)
        verify_unbonded(outcome["寫入後狀態"])
        outcome["測試已執行"] = True
        outcome["階段"] = "觀察完畢"
        outcome["結論"] = "收到兩位元組通知" if received.is_set() else "三秒內未收到兩位元組通知"
    finally:
        try:
            await asyncio.wait_for(client.stop_notify(notifier), CONNECT_SECONDS)
        except Exception as error:
            outcome["停止通知錯誤"] = diagnostic(error)


async def run(outcome, peer_file):
    from bleak import BleakClient, BleakScanner

    peer = peer_file.read_text().strip().casefold() if peer_file.exists() else ""
    if peer and not ADDRESS.fullmatch(peer):
        raise CheckFailed("本機目標位址檔格式錯誤")
    for attempt in range(1, RETRIES + 2):
        outcome["階段"] = "掃描目標錶"
        client = None
        try:
            if peer:
                device = await BleakScanner.find_device_by_address(peer, timeout=SCAN_SECONDS)
                if device is None:
                    raise TimeoutError("五秒內未收到保存位址的廣播")
                outcome.setdefault("目標核對方式", "保存的位址與廣播相符")
            else:
                advertisements = await BleakScanner.discover(timeout=SCAN_SECONDS, return_adv=True)
                device = select_watch(advertisements)
                peer = device.address.casefold()
                outcome["目標核對方式"] = "掃描中唯一的 MK66 名稱"
            path = device.details["path"]
            outcome["連線前狀態"] = status_at(path)
            verify_unbonded(outcome["連線前狀態"])
            if outcome["連線前狀態"]["已連線"] is not False:
                raise CheckFailed("已有桌機連線，或無法確認該連線是否由本次測試建立")
            outcome["階段"] = "建立 GATT 連線"
            client = BleakClient(device, pair=False, timeout=CONNECT_SECONDS)
            await asyncio.wait_for(client.connect(), CONNECT_SECONDS)
            outcome["已連線"] = True
        except Exception as error:
            outcome["連線失敗紀錄"].append({"嘗試": attempt, "階段": outcome["階段"], **diagnostic(error)})
            if client and client.is_connected:
                await asyncio.wait_for(client.disconnect(), CONNECT_SECONDS)
            if not retryable_connection(error) or attempt > RETRIES:
                raise
            await asyncio.sleep(RETRY_DELAY)
            continue
        try:
            await probe(client, path, outcome)
        finally:
            try:
                await asyncio.wait_for(client.disconnect(), CONNECT_SECONDS)
                outcome["已中斷本次連線"] = not client.is_connected
            except Exception as error:
                outcome["中斷連線錯誤"] = diagnostic(error)
        return


def save_report(path, outcome):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(outcome, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    temporary.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer-file", type=Path, default=PEER_FILE, help="本機目標位址檔")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="測試結果 JSON")
    parser.add_argument("--capture-note", default="本次未提供側錄。", help="側錄結果或略過原因")
    args = parser.parse_args()
    outcome = {"時間（台北）": datetime.now(ZoneInfo("Asia/Taipei")).isoformat(timespec="seconds"),
               "階段": "準備", "側錄": args.capture_note, "測試已執行": False,
               "已連線": False, "已訂閱": False, "已嘗試寫入": False, "寫入已回覆": False,
               "通知": [], "連線失敗紀錄": [], "最長通知觀察秒數": NOTIFICATION_SECONDS}
    try:
        asyncio.run(run(outcome, args.peer_file))
    except Exception as error:
        outcome["結論"] = "未完成實錶驗證"
        outcome["錯誤"] = diagnostic(error)
    save_report(args.output, outcome)
    print(json.dumps(outcome, indent=2, ensure_ascii=False))
    return 0 if outcome["測試已執行"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
