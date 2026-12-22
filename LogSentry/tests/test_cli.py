import contextlib
import importlib.util
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from logsentry import cli, notify
from logsentry.config import Config
from logsentry.pipeline import AnalysisResult, FileStat, analyse
from logsentry.rules import RULES
from logsentry.ui import Terminal, print_full_report, print_rules, visible_len
from tests.helpers import SAMPLES, ev

SSH = str(SAMPLES / "ssh_attack.log")


def run(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    stdin_patch = mock.patch("sys.stdin", io.StringIO(stdin)) if stdin is not None else contextlib.nullcontext()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), stdin_patch:
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:           # argparse errors
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.prefix = str(Path(self.tmp.name) / "run")

    def test_basic_run_writes_all_reports(self):
        code, out, _ = run(SSH, "--year", "2026", "-o", self.prefix, "--no-color")
        self.assertEqual(code, 0)
        for suffix in ("_events.json", "_alerts.json", "_alerts.csv", "_parse_errors.json", "_summary.txt", "_report.html"):
            self.assertTrue(Path(self.prefix + suffix).is_file(), suffix)
        self.assertIn("L O G S E N T R Y", out)
        self.assertIn("login_success_after_failures", out)
        self.assertNotIn("\x1b[", out)

    def test_no_reports_and_no_html(self):
        run(SSH, "--year", "2026", "-o", self.prefix, "--no-reports", "-q")
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])
        run(SSH, "--year", "2026", "-o", self.prefix, "--no-html", "-q")
        self.assertFalse(Path(self.prefix + "_report.html").exists())
        self.assertTrue(Path(self.prefix + "_summary.txt").exists())

    def test_quiet_is_one_line(self):
        code, out, _ = run(SSH, "--year", "2026", "--no-reports", "-q")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 1)
        self.assertIn("29 events", out)

    def test_json_output_is_pure_json(self):
        code, out, _ = run(SSH, "--year", "2026", "--no-reports", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["summary"]["events"]), (0, 29))
        self.assertGreater(data["summary"]["by_severity"]["critical"], 0)
        self.assertEqual(data["alerts"][0]["id"], "LS-0001")

    def test_exit_codes(self):
        self.assertEqual(run(SSH, "--year", "2026", "--no-reports", "-q", "--fail-on", "critical")[0], 3)
        self.assertEqual(run(str(SAMPLES / "auth.log"), "--no-reports", "-q", "--fail-on", "critical")[0], 0)
        self.assertEqual(run("/nonexistent.log", "--no-reports", "-q")[0], 1)
        self.assertEqual(run("--no-reports")[0], 2)

    def test_min_severity_filters(self):
        _, out, _ = run(SSH, "--year", "2026", "--no-reports", "--json", "--min-severity", "critical")
        self.assertTrue(all(a["severity"] == "critical" for a in json.loads(out)["alerts"]))

    def test_disable_rule(self):
        _, out, _ = run(SSH, "--year", "2026", "--no-reports", "--json", "--disable", "off_hours_login")
        self.assertNotIn("off_hours_login", {a["rule"] for a in json.loads(out)["alerts"]})
        self.assertEqual(run(SSH, "--disable", "bogus")[0], 2)

    def test_threshold_flags(self):
        _, loose, _ = run(str(SAMPLES / "auth.log"), "--no-reports", "--json", "--threshold", "6")
        self.assertEqual(json.loads(loose)["summary"]["alerts"], 0)
        _, strict, _ = run(str(SAMPLES / "auth.log"), "--no-reports", "--json", "--threshold", "3")
        self.assertEqual(json.loads(strict)["summary"]["alerts"], 1)

    def test_invalid_arguments(self):
        for bad in (["--threshold", "0"], ["--threshold", "x"], ["--packet-limit", "-1"],
                    ["--work-hours", "nine"], ["--zscore", "0"], ["--config", "/nonexistent.json"]):
            self.assertEqual(run(SSH, *bad)[0], 2, bad)

    def test_work_hours_off(self):
        _, out, _ = run(SSH, "--year", "2026", "--no-reports", "--json", "--work-hours", "off")
        self.assertNotIn("off_hours_login", {a["rule"] for a in json.loads(out)["alerts"]})

    def test_config_file_and_cli_precedence(self):
        path = Path(self.tmp.name) / "c.json"
        path.write_text(json.dumps({"threshold": 6}))
        auth = str(SAMPLES / "auth.log")
        _, out, _ = run(auth, "--no-reports", "--json", "--config", str(path))
        self.assertEqual(json.loads(out)["summary"]["alerts"], 0)
        _, out, _ = run(auth, "--no-reports", "--json", "--config", str(path), "--threshold", "5")
        self.assertEqual(json.loads(out)["summary"]["alerts"], 1)
        path.write_text('{"typo_key": 1}')
        self.assertEqual(run(auth, "--config", str(path))[0], 2)
        path.write_text("not json")
        self.assertEqual(run(auth, "--config", str(path))[0], 2)

    def test_example_config_loads(self):
        code, _, _ = run(SSH, "--year", "2026", "--no-reports", "-q", "--config", str(SAMPLES / "config.example.json"))
        self.assertEqual(code, 0)

    def test_blocklist_and_assets_files(self):
        _, out, _ = run(SSH, "--year", "2026", "--no-reports", "--json", "--blocklist", str(SAMPLES / "blocklist.txt"))
        self.assertIn("blocklisted_ip", {a["rule"] for a in json.loads(out)["alerts"]})
        bad = Path(self.tmp.name) / "bad.txt"
        bad.write_text("203.0.113.1\nnot-an-ip\n")
        code, out, _ = run(SSH, "--no-reports", "-q", "--no-banner", "--blocklist", str(bad))
        self.assertEqual(code, 0)
        self.assertIn("ignored invalid entry", out)
        self.assertEqual(run(SSH, "--blocklist", "/nonexistent.txt")[0], 2)

    def test_stdin(self):
        text = Path(SSH).read_text()
        code, out, _ = run("-", "--year", "2026", "--no-reports", "--json", stdin=text)
        self.assertEqual((code, json.loads(out)["summary"]["events"]), (0, 29))

    def test_directory_input_and_empty_directory(self):
        _, out, _ = run(str(SAMPLES), "--year", "2026", "--no-reports", "--json")
        self.assertGreater(json.loads(out)["summary"]["events"], 300)
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        code, out, _ = run(str(empty), "--no-reports", "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["errors"][0]["error"], "Directory contains no supported log files")

    def test_labels_evaluation(self):
        code, out, _ = run(str(SAMPLES / "web.csv"), "--labels", str(SAMPLES / "web.csv"), "-o", self.prefix, "-q")
        self.assertEqual(code, 0)
        data = json.loads(Path(self.prefix + "_evaluation.json").read_text())
        self.assertEqual((data["true_positive"], data["false_positive"]), (3, 0))
        self.assertEqual(run("--labels", str(SAMPLES / "web.csv"), "--no-reports", "-q")[0], 0)

    def test_anonymise_flag(self):
        run(SSH, "--year", "2026", "-o", self.prefix, "-q", "--anonymise", "--anonymise-salt", "x")
        for suffix in ("_events.json", "_alerts.json", "_summary.txt", "_report.html", "_alerts.csv"):
            self.assertNotIn("203.0.113", Path(self.prefix + suffix).read_text(), suffix)

    def test_missing_file_among_valid_ones_is_reported_not_fatal(self):
        code, out, _ = run(SSH, "/nonexistent.log", "--year", "2026", "--no-reports", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["summary"]["parse_errors"]), (0, 1))

    def test_list_rules_and_version(self):
        code, out, _ = run("--list-rules", "--no-color")
        self.assertEqual(code, 0)
        for name in RULES:
            self.assertIn(name[:20], out)
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn("2.0.0", out)

    def test_verbose_shows_cards(self):
        _, out, _ = run(SSH, "--year", "2026", "--no-reports", "--no-color", "-v", "--top", "2")
        self.assertIn("ATT&CK", out)
        self.assertIn("Next", out)

    def test_module_entry_point(self):
        import subprocess, sys
        done = subprocess.run([sys.executable, "-m", "logsentry", "--version"], capture_output=True, text=True,
                              cwd=Path(__file__).resolve().parents[1])
        self.assertEqual(done.returncode, 0)

    def test_webhook_failure_is_a_warning(self):
        code, out, _ = run(SSH, "--year", "2026", "--no-reports", "--no-banner", "--no-color",
                           "--webhook", "ftp://example.invalid")
        self.assertEqual(code, 0)
        self.assertIn("must start with http", out)


class UiTests(unittest.TestCase):
    def result(self):
        from logsentry.parsers import parse_input
        cfg = Config(syslog_year=2026)
        events = parse_input(Path(SSH), cfg)[0]
        result = AnalysisResult(events=events, cfg=cfg, files=[FileStat(SSH, len(events), 0, 0.01),
                                FileStat("missing.log", 0, 1, 0.0, False)])
        result.alerts = analyse(events, cfg)
        result.errors = [{"file": "missing.log", "error": "File does not exist"}]
        result.parse_seconds = 0.05
        return result

    def render(self, **kwargs):
        stream = io.StringIO()
        print_full_report(Terminal(stream=stream, **kwargs), self.result(), verbose=True)
        return stream.getvalue()

    def test_plain_output_has_no_escape_codes(self):
        self.assertNotIn("\x1b", self.render(color=False, unicode_ok=True, width=110))

    def test_colour_output_has_codes(self):
        out = self.render(color=True, unicode_ok=True, width=110)
        self.assertIn("\x1b[", out)
        self.assertGreater(visible_len(out), 100)

    def test_ascii_fallback(self):
        out = self.render(color=False, unicode_ok=False, width=110)
        self.assertTrue(out.isascii())
        self.assertIn("+--", out)

    def test_tables_are_rectangular_and_fit_the_terminal(self):
        for width in (72, 80, 100, 120, 140):
            out = self.render(color=False, unicode_ok=True, width=width)
            lines = out.splitlines()
            self.assertLessEqual(max(len(line) for line in lines), width + 2, f"overflow at width {width}")
            block = []
            for line in lines + [""]:
                if line[:1] in ("┌", "│", "├", "└"):
                    block.append(len(line))
                elif block:
                    self.assertEqual(len(set(block)), 1, f"ragged table at width {width}")
                    self.assertLessEqual(block[0], width, f"table wider than terminal at {width}")
                    block = []

    def test_empty_result(self):
        stream = io.StringIO()
        print_full_report(Terminal(stream=stream, color=False), AnalysisResult())
        self.assertIn("No alerts were generated", stream.getvalue())

    def test_many_alerts_are_truncated(self):
        result = self.result()
        stream = io.StringIO()
        from logsentry.ui import print_alerts
        print_alerts(Terminal(stream=stream, color=False), result, limit=2)
        self.assertIn("more alert(s)", stream.getvalue())

    def test_rules_table(self):
        stream = io.StringIO()
        print_rules(Terminal(stream=stream, color=False, width=120))
        self.assertIn("password_spraying", stream.getvalue())
        narrow = io.StringIO()
        print_rules(Terminal(stream=narrow, color=False, width=72))
        self.assertLessEqual(max(len(line) for line in narrow.getvalue().splitlines()), 72)

    def test_colour_environment_rules(self):
        from logsentry.ui import auto_color
        class Tty(io.StringIO):
            def isatty(self): return True
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertTrue(auto_color(Tty()))
            self.assertFalse(auto_color(io.StringIO()))
        with mock.patch.dict("os.environ", {"NO_COLOR": "1"}, clear=True):
            self.assertFalse(auto_color(Tty()))
        with mock.patch.dict("os.environ", {"FORCE_COLOR": "1"}, clear=True):
            self.assertTrue(auto_color(io.StringIO()))
        with mock.patch.dict("os.environ", {"TERM": "dumb"}, clear=True):
            self.assertFalse(auto_color(Tty()))


class WebhookTests(unittest.TestCase):
    def test_payload_filters_by_severity(self):
        alerts = [{"id": "LS-1", "rule": "r", "severity": "critical", "score": 90, "title": "T", "src_ip": "1.1.1.1", "description": "d"},
                  {"id": "LS-2", "rule": "r", "severity": "low", "score": 10, "title": "L", "src_ip": None, "description": "d"}]
        payload = notify.build_payload(alerts, "high")
        self.assertEqual(len(payload["alerts"]), 1)
        self.assertIn("CRITICAL", payload["text"])
        self.assertIsNone(notify.build_payload(alerts[1:], "high"))

    def test_post_to_local_server(self):
        received = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received["type"] = self.headers["Content-Type"]
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            error = notify.send_webhook(f"http://127.0.0.1:{server.server_port}/hook", {"text": "hi"})
        finally:
            server.shutdown()
            server.server_close()
        self.assertIsNone(error)
        self.assertEqual((received["body"], received["type"]), ({"text": "hi"}, "application/json"))

    def test_bad_urls_and_unreachable(self):
        self.assertIn("http", notify.send_webhook("file:///etc/passwd", {}))
        self.assertIn("failed", notify.send_webhook("http://127.0.0.1:9/", {}, timeout=1))


class AnomalyTests(unittest.TestCase):
    def test_missing_scikit_learn_is_reported(self):
        from logsentry.anomaly import detect_ml_anomalies
        errors = []
        with mock.patch.dict("sys.modules", {"sklearn": None, "sklearn.ensemble": None}):
            self.assertEqual(detect_ml_anomalies([ev(0, "1.1.1.1")], Config(), errors), [])
        self.assertIn("scikit-learn", errors[0]["error"])

    def test_ml_flag_without_enough_sources(self):
        if importlib.util.find_spec("sklearn") is None:
            self.skipTest("scikit-learn not installed")
        errors = []
        from logsentry.anomaly import detect_ml_anomalies
        self.assertEqual(detect_ml_anomalies([ev(0, "1.1.1.1")], Config(), errors), [])
        self.assertIn("at least", errors[0]["error"])

    def test_ml_finds_an_outlier(self):
        if importlib.util.find_spec("sklearn") is None:
            self.skipTest("scikit-learn not installed")
        from logsentry.anomaly import detect_ml_anomalies
        events = []
        for n in range(40):
            events.append(ev(n, f"198.51.100.{n + 1}", "http_request", "GET /", http_status="200"))
        events += [ev(i % 50, "203.0.113.200", "failed_login", user=f"u{i}", dst_port=str(i + 1)) for i in range(400)]
        alerts = detect_ml_anomalies(events, Config())
        self.assertIn("203.0.113.200", {a["src_ip"] for a in alerts})


if __name__ == "__main__":
    unittest.main()
