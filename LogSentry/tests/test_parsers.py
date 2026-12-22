import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from logsentry import parsers
from logsentry.config import Config
from tests.helpers import SAMPLES


class TextParsingTests(unittest.TestCase):
    def test_iso_line_with_ssh_source(self):
        e = parsers.parse_line("2026-11-10T09:00:00Z sshd[1]: Failed password for invalid user demo "
                               "from 203.0.113.45 port 50101 ssh2", 1, "a.log")
        self.assertEqual((e["src_ip"], e["event_type"], e["fields"]["user"]), ("203.0.113.45", "failed_login", "demo"))
        self.assertEqual(e["fields"]["src_port"], "50101")

    def test_source_is_the_from_address_not_the_first_ip(self):
        e = parsers.parse_line("2026-11-10T09:00:00Z host 10.0.0.1 sshd: Failed password for x from 203.0.113.9 port 1", 1, "a")
        self.assertEqual((e["src_ip"], e["dst_ip"]), ("203.0.113.9", "10.0.0.1"))

    def test_syslog_uses_given_year(self):
        e = parsers.parse_line("Nov 10 09:10:01 web01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2",
                               1, "a", year=2026)
        self.assertEqual(e["timestamp"], "2026-11-10T09:10:01Z")

    def test_syslog_future_date_rolls_back_a_year(self):
        now = datetime(2026, 1, 5, tzinfo=timezone.utc)
        self.assertEqual(parsers.parse_syslog_time("Dec", "31", "23:59:59", None, now).year, 2025)
        self.assertEqual(parsers.parse_syslog_time("Jan", "4", "01:00:00", None, now).year, 2026)
        self.assertIsNone(parsers.parse_syslog_time("Feb", "30", "01:00:00", 2026))

    def test_apache_combined(self):
        line = ('203.0.113.60 - bob [10/Nov/2026:09:20:01 +0100] "GET /a?x=1 HTTP/1.1" 404 512 '
                '"-" "sqlmap/1.7"')
        e = parsers.parse_line(line, 1, "access.log")
        self.assertEqual(e["timestamp"], "2026-11-10T08:20:01Z")
        self.assertEqual((e["event_type"], e["src_ip"]), ("http_request", "203.0.113.60"))
        self.assertEqual((e["fields"]["http_status"], e["fields"]["user_agent"], e["fields"]["user"]),
                         ("404", "sqlmap/1.7", "bob"))

    def test_firewall_line(self):
        e = parsers.parse_line("2026-11-10T10:00:01Z fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.88 "
                               "DST=192.0.2.10 PROTO=TCP SPT=44321 DPT=21 SYN", 1, "fw.log")
        self.assertEqual((e["event_type"], e["src_ip"], e["dst_ip"], e["fields"]["dst_port"]),
                         ("firewall_deny", "203.0.113.88", "192.0.2.10", "21"))

    def test_ipv6_source(self):
        e = parsers.parse_line("2026-11-10T09:00:00Z sshd: Failed password for x from 2001:db8::5 port 22 ssh2", 1, "a")
        self.assertEqual(e["src_ip"], "2001:db8::5")

    def test_blank_lines_skipped_and_line_numbers(self):
        events = parsers.parse_lines(["", "first", "  ", "second"], "s")
        self.assertEqual([e["fields"]["line_number"] for e in events], [2, 4])

    def test_clf_time_edge_cases(self):
        self.assertIsNone(parsers.parse_clf_time("garbage"))
        self.assertIsNone(parsers.parse_clf_time("10/Xyz/2026:09:00:00 +0000"))
        self.assertIsNone(parsers.parse_clf_time("32/Nov/2026:09:00:00 +0000"))

    def test_sample_text_files(self):
        events, errors = parsers.parse_text(SAMPLES / "auth.log")
        self.assertEqual((len(events), errors), (6, []))
        events, _ = parsers.parse_text(SAMPLES / "ssh_attack.log", 2026)
        self.assertTrue(all(e["timestamp"] for e in events))

    def test_missing_file(self):
        events, errors = parsers.parse_text(Path("/nonexistent/x.log"))
        self.assertEqual((events, len(errors)), ([], 1))


class StructuredParsingTests(unittest.TestCase):
    def write(self, name, text):
        directory = tempfile.mkdtemp()
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_jsonl_reports_bad_lines(self):
        path = self.write("e.jsonl", '{"timestamp":"2026-11-10T09:00:00Z","src_ip":"203.0.113.1","message":"ok"}\nnot-json\n')
        events, errors = parsers.parse_structured(path)
        self.assertEqual((len(events), len(errors)), (1, 1))
        self.assertEqual(errors[0]["line"], 2)

    def test_non_object_records(self):
        events, errors = parsers.parse_structured(self.write("a.json", '[1, {"message": "x"}, "s"]'))
        self.assertEqual((len(events), len(errors)), (1, 2))

    def test_csv_without_header(self):
        events, errors = parsers.parse_structured(self.write("a.csv", ""))
        self.assertEqual((events, errors[0]["error"]), ([], "CSV is missing a header row"))

    def test_nested_windows_event(self):
        record = {"TimeCreated": "2026-11-10T13:00:00Z", "EventID": 4625,
                  "EventData": {"TargetUserName": "svc", "IpAddress": "198.51.100.77"}}
        events, _ = parsers.parse_structured(self.write("w.json", json.dumps(record)))
        e = events[0]
        self.assertEqual((e["event_type"], e["src_ip"], e["fields"]["user"]), ("failed_login", "198.51.100.77", "svc"))
        self.assertEqual(e["timestamp"], "2026-11-10T13:00:00Z")

    def test_windows_dash_address_is_ignored(self):
        record = {"EventID": 4732, "EventData": {"TargetUserName": "x", "IpAddress": "-"}}
        events, _ = parsers.parse_structured(self.write("w.json", json.dumps(record)))
        self.assertIsNone(events[0]["src_ip"])
        self.assertEqual(events[0]["event_type"], "group_membership_change")

    def test_sample_files(self):
        for name, count in (("web.csv", 6), ("windows_events.jsonl", 9), ("dns_queries.csv", 20)):
            events, errors = parsers.parse_structured(SAMPLES / name)
            self.assertEqual((len(events), errors), (count, []), name)

    def test_parse_input_dispatch(self):
        events, _ = parsers.parse_input(SAMPLES / "web.csv", Config())
        self.assertEqual(events[0]["event_type"], "http_request")


class PcapTests(unittest.TestCase):
    def test_missing_tshark_is_reported(self):
        with mock.patch("logsentry.parsers.shutil.which", return_value=None):
            events, errors = parsers.parse_pcap(Path("x.pcap"))
        self.assertEqual(events, [])
        self.assertIn("TShark", errors[0]["error"])

    def test_tshark_output_conversion(self):
        def row(**kw):
            values = {name: "" for name in parsers.PCAP_FIELDS}
            values.update(kw)
            return "\t".join(values[name] for name in parsers.PCAP_FIELDS)
        lines = [
            row(**{"frame.time_epoch": "1700000000.5", "ip.src": "203.0.113.9", "ip.dst": "192.0.2.8",
                   "tcp.srcport": "5555", "tcp.dstport": "22", "frame.protocols": "eth:ip:tcp"}),
            row(**{"frame.time_epoch": "1700000001", "ip.src": "203.0.113.9", "ip.dst": "192.0.2.8",
                   "http.request.method": "GET", "http.host": "h", "http.request.uri": "/.env",
                   "http.user_agent": "nikto"}),
            row(**{"frame.time_epoch": "1700000002", "ip.src": "192.0.2.50", "dns.qry.name": "a.example"}),
            row(**{"frame.time_epoch": "1700000003", "ipv6.src": "2001:db8::1", "frame.protocols": "eth:ipv6:udp"}),
        ]
        events = parsers.packets_to_events(lines, "cap.pcap")
        self.assertEqual([e["event_type"] for e in events], ["tcp_packet", "http_request", "dns_query", "udp_packet"])
        self.assertEqual(events[0]["fields"]["dst_port"], "22")
        self.assertEqual(events[1]["fields"]["user_agent"], "nikto")
        self.assertEqual(events[3]["src_ip"], "2001:db8::1")

    def test_tshark_failure_and_timeout(self):
        import subprocess
        with mock.patch("logsentry.parsers.shutil.which", return_value="/usr/bin/tshark"):
            with mock.patch("logsentry.parsers.subprocess.run",
                            return_value=mock.Mock(returncode=2, stderr="bad capture", stdout="")):
                self.assertEqual(parsers.parse_pcap(Path("x.pcap"))[1][0]["error"], "bad capture")
            with mock.patch("logsentry.parsers.subprocess.run",
                            side_effect=subprocess.TimeoutExpired("tshark", 1)):
                self.assertEqual(len(parsers.parse_pcap(Path("x.pcap"))[1]), 1)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(__import__("shutil").which("tshark") and (SAMPLES / "capture_demo.pcap").exists(),
                     "needs TShark and samples/capture_demo.pcap (see samples/make_demo_capture.py)")
class RealCaptureTests(unittest.TestCase):
    """End-to-end test against the bundled synthetic capture (needs TShark)."""

    def test_demo_capture_detections(self):
        from logsentry.pipeline import analyse
        events, errors = parsers.parse_pcap(SAMPLES / "capture_demo.pcap")
        self.assertEqual((len(events), errors), (164, []))
        found = {a["rule"] for a in analyse(events, Config())}
        self.assertTrue({"possible_port_scan", "high_packet_rate", "dns_tunnelling",
                         "scanner_user_agent", "suspicious_http_path"} <= found)

    def test_packet_limit(self):
        events, _ = parsers.parse_pcap(SAMPLES / "capture_demo.pcap", packet_limit=10)
        self.assertEqual(len(events), 10)

    def test_corrupt_capture_is_an_error_not_a_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.pcap"
            bad.write_bytes(b"this is not a capture")
            events, errors = parsers.parse_pcap(bad)
        self.assertEqual(events, [])
        self.assertEqual(len(errors), 1)
