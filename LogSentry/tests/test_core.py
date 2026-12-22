import unittest
from datetime import datetime, timezone

from logsentry import utils
from logsentry.config import Config, ConfigError, parse_work_hours
from logsentry.events import (as_port, enrich_fields, infer_event_type, is_failed_login,
                              is_login_success, is_packet_event, make_event)
from tests.helpers import ev


class UtilsTests(unittest.TestCase):
    def test_timestamp_normalises_to_utc(self):
        self.assertEqual(utils.to_text(utils.to_datetime("2026-11-10T10:00:00+01:00")), "2026-11-10T09:00:00Z")

    def test_epoch_seconds_and_milliseconds(self):
        self.assertEqual(utils.to_text(utils.to_datetime("1700000000")), "2023-11-14T22:13:20Z")
        self.assertEqual(utils.to_text(utils.to_datetime(1700000000000)), "2023-11-14T22:13:20Z")

    def test_compact_date_is_not_read_as_epoch(self):
        self.assertEqual(utils.to_datetime("20261110").year, 2026)

    def test_bad_values(self):
        for value in (None, "", "   ", "not a date", "nan", "inf"):
            self.assertIsNone(utils.to_datetime(value))

    def test_naive_datetime_is_utc(self):
        self.assertEqual(utils.to_datetime(datetime(2026, 1, 1)).tzinfo, timezone.utc)

    def test_valid_ip(self):
        self.assertEqual(utils.valid_ip(" 203.0.113.5 "), "203.0.113.5")
        self.assertEqual(utils.valid_ip("2001:DB8::1"), "2001:db8::1")
        self.assertEqual(utils.valid_ip("[::1]"), "::1")
        for bad in (None, "", "999.1.1.1", "abc", "1.2.3"):
            self.assertIsNone(utils.valid_ip(bad))

    def test_entropy(self):
        self.assertEqual(utils.shannon_entropy(""), 0.0)
        self.assertEqual(utils.shannon_entropy("aaaa"), 0.0)
        self.assertGreater(utils.shannon_entropy("q8z1x7c4v2b9n5m3"), 3.5)

    def test_first_value_is_case_insensitive(self):
        self.assertEqual(utils.first_value({" Src_IP ": "1.1.1.1"}, ("src_ip",)), "1.1.1.1")
        self.assertIsNone(utils.first_value({"a": ""}, ("a",)))

    def test_truncate(self):
        self.assertEqual(utils.truncate("abcdef", 4), "abc…")
        self.assertEqual(utils.truncate("a  b", 10), "a b")


class EventTests(unittest.TestCase):
    def test_type_inference(self):
        cases = {
            "Failed password for root from 1.2.3.4": "failed_login",
            "Accepted publickey for bob from 1.2.3.4": "login_success",
            "Invalid user admin from 1.2.3.4": "invalid_user",
            "GET /index.html": "http_request",
            "[UFW BLOCK] SRC=1.2.3.4 DST=5.6.7.8 DPT=22": "firewall_deny",
            "[UFW ALLOW] SRC=1.2.3.4 DST=5.6.7.8 DPT=22": "firewall_allow",
            "client query: example.com IN A": "dns_query",
            "something unrelated": "log_event",
        }
        for text, expected in cases.items():
            self.assertEqual(infer_event_type(text, {}), expected, text)

    def test_windows_event_ids(self):
        self.assertEqual(infer_event_type("x", {"event_id": "4625"}), "failed_login")
        self.assertEqual(infer_event_type("EventID=4624 logon", {}), "login_success")
        self.assertEqual(infer_event_type('{"EventID": 4732}', {}), "group_membership_change")

    def test_lowercase_get_is_not_http(self):
        self.assertEqual(infer_event_type("could not get /var/log", {}), "log_event")

    def test_enrich_aliases_and_text(self):
        fields = enrich_fields({"Status": "404", "TargetUserName": "bob", "dport": "443"}, "GET /x")
        self.assertEqual((fields["http_status"], fields["user"], fields["dst_port"]), ("404", "bob", "443"))
        self.assertEqual(fields["http_uri"], "/x")

    def test_enrich_rejects_bad_values(self):
        fields = enrich_fields({"status": "ok", "dport": "99999"}, "")
        self.assertNotIn("http_status", fields)
        self.assertNotIn("dst_port", fields)

    def test_enrich_never_overwrites(self):
        self.assertEqual(enrich_fields({"user": "alice"}, "Failed password for bob from 1.1.1.1")["user"], "alice")

    def test_user_from_text(self):
        self.assertEqual(enrich_fields({}, "Failed password for invalid user demo from 1.1.1.1")["user"], "demo")

    def test_make_event_schema(self):
        event = make_event("2026-11-10T09:00:00Z", "203.0.113.1", "bad", None, "Failed password", {}, "a.log")
        self.assertEqual(set(event), {"timestamp", "src_ip", "dst_ip", "event_type", "raw", "fields", "source"})
        self.assertIsNone(event["dst_ip"])
        self.assertEqual(event["event_type"], "failed_login")

    def test_make_event_does_not_mutate_input(self):
        original = {"a": 1}
        make_event(None, None, None, None, "GET /x", original, "s")
        self.assertEqual(original, {"a": 1})

    def test_predicates(self):
        self.assertTrue(is_failed_login(ev(0, "1.1.1.1", "failed_login")))
        self.assertFalse(is_failed_login(ev(0, "1.1.1.1", "login_success", "authentication failure")))
        self.assertFalse(is_failed_login(ev(0, "1.1.1.1", "http_request", "Failed password")))
        self.assertTrue(is_failed_login(ev(0, "1.1.1.1", "auth", "Failed password for x")))
        self.assertTrue(is_login_success(ev(0, "1.1.1.1", "login_success")))
        self.assertTrue(is_packet_event(ev(0, "1.1.1.1", "tcp_packet")))
        self.assertTrue(is_packet_event(ev(0, "1.1.1.1", "log_event", source="cap.pcap")))
        self.assertEqual(as_port("0"), None)
        self.assertEqual(as_port("443"), 443)


class ConfigTests(unittest.TestCase):
    def test_defaults_validate(self):
        self.assertEqual(Config().validate().threshold, 5)

    def test_layering(self):
        cfg = Config.build({"threshold": 9, "window": 3}, {"threshold": 4, "window": None})
        self.assertEqual((cfg.threshold, cfg.window), (4, 3))

    def test_rejects_bad_values(self):
        for bad in ({"threshold": 0}, {"threshold": "x"}, {"nope": 1}, {"blocklist": ["junk"]},
                    {"blocklist": "1.1.1.1"}, {"packet_limit": -1}, {"zscore_threshold": 0}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                Config.build(bad)

    def test_work_hours(self):
        self.assertEqual(parse_work_hours("08-18"), (8, 18))
        self.assertEqual(parse_work_hours("off"), (None, None))
        for bad in ("8", "a-b", "10-10", "0-30"):
            with self.assertRaises(ConfigError):
                parse_work_hours(bad)
        cfg = Config.build({"work_hours": "off"})
        self.assertIsNone(cfg.work_start)


if __name__ == "__main__":
    unittest.main()
