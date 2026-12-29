"""Captures of ordinary traffic that must never raise a review alert.

The scan rule counts distinct destination ports per source/target pair, so the
false positives that matter are the shapes real networks produce all day: one
client talking to one service over and over, and one server answering many
clients. If a change makes any of these alert, the rule has started crying wolf
and the finding is the test, not the capture.
"""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import make_demo as demo
import workbench as wb


class SafeCaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'safe.pcap'

    def write(self, frames):
        self.path.write_bytes(demo.capture(frames))

    def report(self):
        return wb.investigate(self.path)

    def test_one_client_repeating_one_service_is_not_a_scan(self):
        self.write([demo.tcp_frame(443) for _ in range(40)])
        report = self.report()
        self.assertEqual(report['alerts'], [])
        self.assertEqual(report['stats']['total_directional_flows'], 1)

    def test_a_server_answering_many_clients_is_not_a_scan(self):
        frames = []
        for i in range(15):
            frames.append(demo.tcp_frame(443, src='192.0.2.%d' % (100 + i),
                                         sport=40000 + i))
        self.write(frames)
        report = self.report()
        self.assertEqual(report['alerts'], [])
        self.assertEqual(report['stats']['conversations'], 15)

    def test_dns_lookups_alone_never_alert(self):
        self.write([demo.dns_frame() for _ in range(10)])
        report = self.report()
        self.assertEqual(report['alerts'], [])
        self.assertEqual(report['stats']['dns_questions'], 10)

    def test_a_client_visiting_several_hosts_on_https_is_not_a_scan(self):
        # the same destination port on different hosts is browsing, not a scan
        frames = [demo.tcp_frame(443, dst='198.51.100.%d' % (20 + i)) for i in range(8)]
        self.write(frames)
        self.assertEqual(self.report()['alerts'], [])

    def test_the_scan_rule_still_fires_on_the_real_shape(self):
        # the guard above must not have disarmed the rule itself
        self.write([demo.tcp_frame(port) for port in range(20, 32)])
        self.assertEqual(len(self.report()['alerts']), 1)

    def test_a_safe_capture_still_exits_zero(self):
        self.write([demo.tcp_frame(443) for _ in range(5)])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wb.main([str(self.path)]), 0)
