import csv
import json
import tempfile
import unittest
from pathlib import Path

from logsentry import scoring
from logsentry.config import Config
from logsentry.evaluation import evaluate_labels
from logsentry.html_report import render_html
from logsentry.parsers import parse_input
from logsentry.pipeline import AnalysisResult, analyse
from logsentry.privacy import Anonymiser, anonymise
from logsentry.reporting import ALERT_COLUMNS, write_reports
from tests.helpers import SAMPLES, ev


def load(*names, year=2026, cfg=None):
    cfg = cfg or Config(syslog_year=year)
    events = []
    for name in names:
        events += parse_input(SAMPLES / name, cfg)[0]
    return events, cfg


class ScoringTests(unittest.TestCase):
    def test_severity_bands(self):
        self.assertEqual([scoring.severity_for(n) for n in (0, 29, 30, 59, 60, 79, 80, 100)],
                         ["low", "low", "medium", "medium", "high", "high", "critical", "critical"])

    def test_scores_stay_in_range_and_grow_with_evidence(self):
        small = {"rule": "repeated_failed_logins", "event_indices": [0]}
        large = {"rule": "repeated_failed_logins", "event_indices": list(range(5000))}
        self.assertLess(scoring.score_alert(small), scoring.score_alert(large))
        self.assertLessEqual(scoring.score_alert({"rule": "log4shell_exploit", "event_indices": list(range(99999))}, True), 100)

    def test_critical_asset_raises_score(self):
        alert = {"rule": "possible_port_scan", "event_indices": [0, 1]}
        self.assertGreater(scoring.score_alert(alert, True), scoring.score_alert(alert, False))

    def test_grouping_merges_same_rule_and_source(self):
        a = {"rule": "suspicious_http_path", "src_ip": "1.1.1.1", "timestamp": "2026-11-10T09:00:05Z",
             "description": "d", "event_indices": [3], "indicators": ["/.env"]}
        b = dict(a, timestamp="2026-11-10T09:00:01Z", event_indices=[1], indicators=["/wp-login"])
        c = dict(a, src_ip="2.2.2.2", event_indices=[9])
        merged = scoring.group_alerts([a, b, c])
        self.assertEqual(len(merged), 2)
        first = next(m for m in merged if m["src_ip"] == "1.1.1.1")
        self.assertEqual((first["occurrences"], first["event_indices"]), (2, [1, 3]))
        self.assertEqual(first["first_seen"], "2026-11-10T09:00:01Z")
        self.assertIn("/wp-login", first["description"])

    def test_finalise_orders_by_score_and_assigns_ids(self):
        events, cfg = load("ssh_attack.log", "access.log")
        alerts = analyse(events, cfg)
        self.assertEqual([a["id"] for a in alerts[:3]], ["LS-0001", "LS-0002", "LS-0003"])
        scores = [a["score"] for a in alerts]
        self.assertEqual(scores, sorted(scores, reverse=True))
        for alert in alerts:
            self.assertIn(alert["severity"], {"low", "medium", "high", "critical"})
            self.assertTrue(alert["recommendation"])
            self.assertTrue(alert["evidence"])
            self.assertLessEqual(alert["first_seen"], alert["last_seen"])


class SampleDetectionTests(unittest.TestCase):
    """End-to-end: the bundled samples must trigger the rules they were written for."""

    def rules_for(self, *names, cfg=None):
        events, cfg = load(*names, cfg=cfg)
        return {a["rule"] for a in analyse(events, cfg)}

    def test_original_samples_unchanged(self):
        events, cfg = load("auth.log", "web.csv")
        alerts = analyse(events, cfg)
        self.assertEqual(len(events), 12)
        # one brute-force alert, plus suspicious-path alerts merged per source address
        self.assertEqual({a["rule"] for a in alerts}, {"repeated_failed_logins", "suspicious_http_path"})
        self.assertEqual(sum(a["rule"] == "repeated_failed_logins" for a in alerts), 1)
        self.assertEqual(sum(a["occurrences"] for a in alerts if a["rule"] == "suspicious_http_path"), 3)

    def test_ssh_sample(self):
        self.assertTrue({"repeated_failed_logins", "password_spraying", "login_success_after_failures",
                         "privilege_escalation", "off_hours_login"} <= self.rules_for("ssh_attack.log"))

    def test_access_sample(self):
        self.assertTrue({"sql_injection", "cross_site_scripting", "command_injection", "log4shell_exploit",
                         "scanner_user_agent", "http_error_burst", "suspicious_http_path"}
                        <= self.rules_for("access.log"))

    def test_firewall_sample(self):
        self.assertTrue({"possible_port_scan", "high_packet_rate"} <= self.rules_for("firewall.log"))

    def test_windows_sample(self):
        self.assertTrue({"repeated_failed_logins", "login_success_after_failures", "privilege_escalation"}
                        <= self.rules_for("windows_events.jsonl"))

    def test_dns_sample(self):
        self.assertIn("dns_tunnelling", self.rules_for("dns_queries.csv"))

    def test_blocklist_and_critical_assets(self):
        cfg = Config(syslog_year=2026, blocklist=["203.0.113.99"], critical_assets=["192.0.2.10"])
        events, _ = load("ssh_attack.log", "firewall.log", cfg=cfg)
        alerts = analyse(events, cfg)
        self.assertIn("blocklisted_ip", {a["rule"] for a in alerts})
        scan = next(a for a in alerts if a["rule"] == "possible_port_scan")
        self.assertTrue(scan["asset_hit"])

    def test_clean_traffic_has_no_alerts(self):
        events = [ev(i * 30, f"198.51.100.{i % 5 + 10}", "http_request", "GET /about", http_uri="/about",
                     http_status="200") for i in range(60)]
        self.assertEqual(analyse(events, Config()), [])


class EvaluationTests(unittest.TestCase):
    def test_sample_labels(self):
        result = evaluate_labels(SAMPLES / "web.csv")
        self.assertEqual((result["evaluated_rows"], result["true_positive"], result["true_negative"],
                          result["false_positive"], result["false_negative"]), (6, 3, 3, 0, 0))
        self.assertEqual((result["precision"], result["recall"], result["f1_score"]), (1.0, 1.0, 1.0))
        self.assertIn("do not establish", result["note"])

    def test_unclear_labels_are_skipped_and_misses_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "l.csv"
            path.write_text("timestamp,src_ip,request,label\n"
                            "2026-11-10T09:00:00Z,198.51.100.1,GET /index,benign\n"
                            "2026-11-10T09:00:01Z,198.51.100.1,GET /stealthy,malicious\n"
                            "2026-11-10T09:00:02Z,198.51.100.1,GET /.env,benign\n"
                            "2026-11-10T09:00:03Z,198.51.100.1,GET /x,maybe\n", encoding="utf-8")
            result = evaluate_labels(path)
        self.assertEqual((result["true_positive"], result["false_negative"], result["false_positive"],
                          result["true_negative"], result["skipped_rows"]), (0, 1, 1, 1, 1))
        self.assertEqual(result["precision"], 0.0)

    def test_missing_file_and_header(self):
        self.assertIn("error", evaluate_labels(Path("/nonexistent.csv")))
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / "e.csv"
            empty.write_text("")
            self.assertIn("header", evaluate_labels(empty)["error"])


class ReportTests(unittest.TestCase):
    def build(self):
        events, cfg = load("ssh_attack.log", "access.log")
        result = AnalysisResult(events=events, cfg=cfg, errors=[{"file": "x.log", "error": "bad <b>"}])
        result.alerts = analyse(events, cfg)
        return result

    def test_report_files(self):
        result = self.build()
        result.evaluation = {"precision": 1.0}
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "nested" / "run"
            outputs = write_reports(prefix, result)
            self.assertEqual(len(outputs), 6)
            self.assertEqual(len(json.loads(Path(f"{prefix}_events.json").read_text())), len(result.events))
            alerts = json.loads(Path(f"{prefix}_alerts.json").read_text())
            self.assertEqual(alerts[0]["id"], "LS-0001")
            with Path(f"{prefix}_alerts.csv").open(newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(list(rows[0]), ALERT_COLUMNS)
            self.assertEqual(len(rows), len(alerts))
            summary = Path(f"{prefix}_summary.txt").read_text()
            self.assertIn("LOGSENTRY ANALYSIS SUMMARY", summary)
            self.assertIn("not proof", summary)

    def test_empty_report(self):
        with tempfile.TemporaryDirectory() as directory:
            outputs = write_reports(Path(directory) / "r", AnalysisResult())
            self.assertEqual(len(outputs), 5)
            self.assertIn("No alerts", Path(f"{directory}/r_summary.txt").read_text())

    def test_html_is_escaped_and_self_contained(self):
        events = [ev(0, "203.0.113.5", "http_request", 'GET /<script>alert(1)</script>.php',
                     http_uri="/<script>alert(1)</script>.php", user_agent="<img src=x onerror=alert(1)>")]
        result = AnalysisResult(events=events, errors=[{"file": "<i>x</i>", "error": "<b>bad</b>"}])
        result.alerts = analyse(events, Config())
        result.alerts.append(dict(result.alerts[0] if result.alerts else {}, id="LS-9999"))
        html = render_html(result)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<b>bad</b>", html)
        self.assertIn("Content-Security-Policy", html)
        for forbidden in ("http://", "https://", "src=", "<link", "<script"):
            self.assertNotIn(forbidden, html, forbidden)

    def test_html_renders_all_sections(self):
        html = render_html(self.build())
        for part in ("LogSentry report", "Severity", "Alerts over time", "Top sources", "Rule coverage", "<svg"):
            self.assertIn(part, html)

    def test_html_empty(self):
        self.assertIn("No alerts were generated", render_html(AnalysisResult()))


class PrivacyTests(unittest.TestCase):
    def test_ips_and_users_are_pseudonymised_consistently(self):
        anon = Anonymiser("salt", {"alice"})
        text = anon.scrub_text("alice logged in from 203.0.113.5 then 203.0.113.5 and 2001:db8::1")
        self.assertNotIn("alice", text)
        self.assertNotIn("203.0.113.5", text)
        self.assertNotIn("2001:db8::1", text)
        self.assertEqual(text.count(anon.scrub_text("203.0.113.5")), 2)

    def test_salt_controls_pseudonyms(self):
        self.assertEqual(Anonymiser("a").scrub_text("1.2.3.4"), Anonymiser("a").scrub_text("1.2.3.4"))
        self.assertNotEqual(Anonymiser("a").scrub_text("1.2.3.4"), Anonymiser("b").scrub_text("1.2.3.4"))

    def test_timestamps_and_non_ips_survive(self):
        text = Anonymiser("s").scrub_text("2026-11-10T09:00:00Z version 1.2.3 eth:ip:tcp")
        self.assertEqual(text, "2026-11-10T09:00:00Z version 1.2.3 eth:ip:tcp")

    def test_deep_copy_of_events_and_alerts(self):
        events, cfg = load("ssh_attack.log")
        alerts = analyse(events, cfg)
        anon_events, anon_alerts = anonymise(events, alerts, "s")
        blob = json.dumps([anon_events, anon_alerts])
        self.assertNotIn("203.0.113", blob)
        self.assertNotIn("root", blob)
        self.assertIn("203.0.113", json.dumps(events))      # originals untouched


if __name__ == "__main__":
    unittest.main()
