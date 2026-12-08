import asyncio
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from scripts import quick_gasp_test as gasp


def characteristic(handle, uuid, permission):
    return SimpleNamespace(handle=handle, uuid=gasp.BASE.format(uuid), service_uuid=gasp.SERVICE,
                           properties=[permission])


def fake_client(writer, notifier):
    chars = {writer.handle: writer, notifier.handle: notifier}
    return SimpleNamespace(services=SimpleNamespace(get_characteristic=chars.get),
                           start_notify=AsyncMock(), write_gatt_char=AsyncMock(), stop_notify=AsyncMock())


class QuickGaspTests(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_receipt_keeps_cancelled_operation_without_address(self):
        async def wait_for_services():
            await asyncio.Event().wait()

        try:
            await asyncio.wait_for(wait_for_services(), 0.001)
        except TimeoutError as error:
            report = gasp.diagnostic(error)
        self.assertEqual(report["類型"], "TimeoutError")
        self.assertTrue(any("wait_for_services" in frame
                            for entry in report["例外呼叫堆疊"] for frame in entry["函式位置"]))
        redacted = gasp.diagnostic(ValueError("02:00:00:00:00:01 /org/bluez/hci0/dev_02_00_00_00_00_01"))
        self.assertEqual(redacted["底層訊息"], "<裝置位址> /org/bluez/hci0/<裝置路徑>")

    async def test_only_notification_after_one_confirmed_write_counts(self):
        writer = characteristic(0x0012, "33f1", "write")
        notifier = characteristic(0x0014, "33f2", "notify")
        client = fake_client(writer, notifier)
        state = {"已配對": False, "已綁定": False, "已連線": True}
        outcome = {"通知": []}
        notify = None

        async def start(char, callback):
            nonlocal notify
            notify = callback
            callback(char, bytearray(b"\xff\xff"))

        async def write(char, message, *, response):
            notify(notifier, bytearray(b"\xa1"))
            notify(notifier, bytearray(b"\xab\xcd"))

        client.start_notify.side_effect = start
        client.write_gatt_char.side_effect = write
        with patch.object(gasp, "status_at", return_value=state):
            await gasp.probe(client, "測試路徑", outcome)
        client.write_gatt_char.assert_awaited_once_with(writer, b"\xa1", response=True)
        client.stop_notify.assert_awaited_once_with(notifier)
        self.assertEqual([item["Hex"] for item in outcome["通知"]], ["a1", "abcd"])
        self.assertEqual(outcome["兩位元組通知"]["Handle"], "0x0014")

    async def test_handle_with_different_uuid_stops_before_subscription_or_write(self):
        client = fake_client(characteristic(0x0012, "fd03", "write"),
                             characteristic(0x0014, "33f2", "notify"))
        with self.assertRaisesRegex(gasp.CheckFailed, "Handle"):
            await gasp.probe(client, "測試路徑", {"通知": []})
        client.start_notify.assert_not_awaited()
        client.write_gatt_char.assert_not_awaited()

    async def test_connection_retry_uses_a_fresh_device_after_timeout(self):
        address = "02:00:00:00:00:01"
        first = SimpleNamespace(address=address, details={"path": "/first"})
        second = SimpleNamespace(address=address, details={"path": "/second"})
        scanner = SimpleNamespace(find_device_by_address=AsyncMock(side_effect=[first, second]))
        timed_out = SimpleNamespace(is_connected=False, connect=AsyncMock(side_effect=TimeoutError))
        connected = SimpleNamespace(is_connected=False, connect=AsyncMock(), disconnect=AsyncMock())
        constructor = Mock(side_effect=[timed_out, connected])
        bleak = SimpleNamespace(BleakClient=constructor, BleakScanner=scanner)
        outcome = {"連線失敗紀錄": []}
        state = {"已配對": False, "已綁定": False, "已連線": False}
        with tempfile.TemporaryDirectory() as directory:
            peer_file = Path(directory) / "peer"
            peer_file.write_text(address)
            with (patch.dict("sys.modules", {"bleak": bleak}),
                  patch.object(gasp, "status_at", return_value=state),
                  patch.object(gasp, "probe", new_callable=AsyncMock) as probe,
                  patch.object(gasp.asyncio, "sleep", new_callable=AsyncMock) as sleep):
                await gasp.run(outcome, peer_file)
        self.assertEqual([call.args[0] for call in constructor.call_args_list], [first, second])
        sleep.assert_awaited_once_with(2)
        probe.assert_awaited_once_with(connected, "/second", outcome)
        connected.disconnect.assert_awaited_once()
        self.assertEqual(outcome["連線失敗紀錄"][0]["階段"], "建立 GATT 連線")

    async def test_paired_state_stops_before_write(self):
        client = fake_client(characteristic(0x0012, "33f1", "write"),
                             characteristic(0x0014, "33f2", "notify"))
        state = {"已配對": True, "已綁定": True, "已連線": True}
        with patch.object(gasp, "status_at", return_value=state):
            with self.assertRaisesRegex(gasp.CheckFailed, "未配對"):
                await gasp.probe(client, "測試路徑", {"通知": []})
        client.start_notify.assert_not_awaited()
        client.write_gatt_char.assert_not_awaited()
