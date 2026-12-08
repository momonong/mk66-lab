"""以合成診斷檔驗證本機收件、報告與配對證據界線。"""

import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

from test_hci_trace import OTHER, RPA, SECRET, TARGET, capture, connection, disconnection, example_capture
from test_pixel_sync import MEMBER


ROOT = Path(__file__).resolve().parents[1]


class PixelInboxTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inbox = self.root / "inbox"
        self.output = self.root / "reports"

    def command(self, action, *args):
        return [sys.executable, "-B", "-m", "scripts.watch_pixel_sync", action,
                *map(str, args), "--inbox", str(self.inbox), "--output", str(self.output)]

    def submit(self, path):
        return subprocess.run(self.command("submit", path), capture_output=True, text=True, cwd=ROOT,
                              timeout=10)

    def reports(self):
        return list(self.output.glob("*.json"))

    def wait_for_reports(self, count):
        until = time.monotonic() + 10
        while len(self.reports()) != count and time.monotonic() < until:
            time.sleep(0.02)
        self.assertEqual(len(self.reports()), count)

    def start_watcher(self):
        process = subprocess.Popen(self.command("watch"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, cwd=ROOT)

        def stop():
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=5)

        self.addCleanup(stop)
        self.assertTrue(select.select([process.stdout], [], [], 10)[0])
        self.assertIn("監聽已啟動", process.stdout.readline())
        return process

    def test_same_h4_in_two_formats_only_creates_one_private_report(self):
        blob = example_capture()
        filename = self.root / "a-private-file.log"
        filename.write_bytes(blob)
        archive = self.root / "another-private-file.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as dst:
            dst.writestr(MEMBER, blob)
        for path in (filename, archive):
            result = self.submit(path)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.reports()), 1)
        report_path = self.reports()[0]
        self.assertEqual(report_path.stat().st_mode & 0o777, 0o600)
        body = report_path.read_text()
        for private in (TARGET, filename.name, archive.name, hashlib.sha256(blob).hexdigest(), SECRET.decode()):
            self.assertNotIn(private.lower(), (report_path.name + body).lower())
        comparison = json.loads(body)["desktop_comparison"]
        self.assertIsNone(comparison["desktop"])
        phone = comparison["pixel"][0]
        self.assertEqual(phone["smp_failures"][0]["details"]["reason_code"], "0x05")
        self.assertEqual(phone["encryption_events"][0]["details"]["status_code"], "0x05")
        self.assertEqual(phone["att_errors"][0]["details"]["error_code"], "0x05")

    def test_keeps_separate_epochs_and_uses_configured_peer(self):
        path = self.root / "multi.log"
        path.write_bytes(capture(connection(0x12, OTHER), disconnection(0x12),
                                 connection(0x12), disconnection(0x12), connection(0x12)))
        original = self.submit(path)
        self.assertEqual(original.returncode, 2)
        self.assertEqual(self.reports(), [])
        (self.inbox / ".peer").write_text(TARGET + "\n")
        result = self.submit(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(self.reports()[0].read_text())
        self.assertEqual(data["identity_basis"], "configured_peer")
        self.assertEqual([x["connection"] for x in data["desktop_comparison"]["pixel"]], [1, 2])
        self.assertEqual([x["closed"] for x in data["analysis"]["timeline"]["connections"]], [True, False])
        self.assertNotIn(OTHER.lower(), self.reports()[0].read_text().lower())

    def test_automatic_and_configured_alias_selection_share_one_report(self):
        path = self.root / "one-peer.log"
        path.write_bytes(capture(connection(0x12, rpa=RPA), disconnection(0x12)))
        self.assertEqual(self.submit(path).returncode, 0)
        first, = self.reports()
        (self.inbox / ".peer").write_text(RPA + "\n")
        self.assertEqual(self.submit(path).returncode, 0)
        self.assertEqual(self.reports(), [first])

    def test_does_not_report_partial_write_at_complete_record_boundary(self):
        self.start_watcher()
        blob = capture(connection(0x12), disconnection(0x12))
        prefix = len(capture(connection(0x12)))
        with (self.inbox / "btsnoop_hci.log").open("wb") as dst:
            dst.write(blob[:prefix])
            dst.flush()
            self.assertEqual(select.select([], [], [], 0.15)[0], [])
            self.assertEqual(self.reports(), [])
            dst.write(blob[prefix:])
        self.wait_for_reports(1)
        report = json.loads(self.reports()[0].read_text())
        self.assertTrue(report["analysis"]["timeline"]["connections"][0]["closed"])

    def test_old_close_event_does_not_publish_a_reopened_capture(self):
        process = self.start_watcher()
        path = self.inbox / "btsnoop_hci.log"
        process.send_signal(signal.SIGSTOP)
        os.waitid(os.P_PID, process.pid, os.WSTOPPED | os.WNOWAIT)
        try:
            path.write_bytes(example_capture())
            prefix = capture(connection(0x12))
            complete = capture(connection(0x12), disconnection(0x12))
            with path.open("wb") as writer:
                writer.write(prefix)
                writer.flush()
                process.send_signal(signal.SIGCONT)
                self.assertTrue(select.select([process.stdout], [], [], 10)[0])
                self.assertIn("仍有開啟的寫入端", process.stdout.readline())
                self.assertEqual(self.reports(), [])
                writer.write(complete[len(prefix):])
        finally:
            process.send_signal(signal.SIGCONT)
        self.wait_for_reports(1)

    def test_corrupt_input_and_bad_zip_checksum_leave_no_report(self):
        original = example_capture()
        path = self.root / "cut.log"
        path.write_bytes(original[:-1])
        self.assertEqual(self.submit(path).returncode, 2)
        archive = self.root / "invalid.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as dst:
            dst.writestr(MEMBER, original)
        damaged = archive.read_bytes().replace(original, original[:27] + bytes([original[27] ^ 1]) + original[28:])
        archive.write_bytes(damaged)
        result = self.submit(archive)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(archive.name, result.stderr)
        self.assertEqual(self.reports(), [])

    def test_startup_reconciles_an_atomic_queued_file(self):
        self.inbox.mkdir(mode=0o700)
        tmp = self.inbox / ".finish-copy"
        tmp.write_bytes(example_capture(True))
        tmp.replace(self.inbox / ("a" * 32 + "-btsnoop_hci.log"))
        self.start_watcher()
        self.wait_for_reports(1)
        comparison = json.loads(self.reports()[0].read_text())["desktop_comparison"]
        self.assertTrue(comparison["pixel"][0]["encryption_events"][0]["details"]["enabled"])

    def test_submit_to_running_monitor(self):
        self.start_watcher()
        path = self.root / "pixel.export"
        path.write_bytes(example_capture(True))
        result = self.submit(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.wait_for_reports(1)

    def test_parallel_one_line_submissions_finish_without_a_watcher(self):
        first, second = self.root / "first.log", self.root / "second.log"
        first.write_bytes(example_capture())
        second.write_bytes(example_capture(True))
        with subprocess.Popen(self.command("submit", first), cwd=ROOT, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process:
            result = self.submit(second)
            self.assertEqual(result.returncode, 0, result.stderr)
            _, errors = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(len(self.reports()), 2)
