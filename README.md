# LogSentry

**Automated log and network-capture threat triage for the terminal.**

LogSentry reads security logs and packet captures, turns every record into one common event format, runs **18 transparent detection rules**, scores and ranks the alerts (0-100, mapped to MITRE ATT&CK), and writes JSON, CSV, text and HTML reports. It is offline, dependency-free (Python standard library only) and built for Kali Linux and any other terminal.

[![Tests](https://github.com/Adamss-Reed/LogSentry/actions/workflows/tests.yml/badge.svg)](https://github.com/Adamss-Reed/LogSentry/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

> **Status:** beta, first-stage triage tool. It surfaces leads for a human analyst. It is not a SIEM, an EDR, or a replacement for incident response, and an alert is not proof of compromise.

```text
  ▄▀▀▀▄  L O G S E N T R Y  v2.0.0
  █ ◆ █  Automated log & network-capture threat triage
  ▀▄▄▄▀  Offline · transparent rules · MITRE ATT&CK-mapped

── Overview ──────────────────────────────────────────────────────────
  Events 289   Alerts 23   Parse problems 0   Speed 7,485 ev/s
  13 urgent alert(s) need attention

  CRITICAL  ██████████░░░░░░░░░░░░░░░░░░░░░░ 3
  HIGH      ████████████████████████████████ 10
  MEDIUM    █████████████████████████████░░░ 9
  LOW       ███░░░░░░░░░░░░░░░░░░░░░░░░░░░░░ 1

── Alerts (23) ───────────────────────────────────────────────────────
┌─────────┬───────┬──────────┬──────────────────────────────┬─────────────────┐
│ ID      │ SCORE │ SEVERITY │ RULE                         │ SOURCE          │
├─────────┼───────┼──────────┼──────────────────────────────┼─────────────────┤
│ LS-0001 │    89 │ CRITICAL │ login_success_after_failures │ 203.0.113.77    │
│ LS-0003 │    81 │ CRITICAL │ log4shell_exploit            │ 203.0.113.24    │
│ LS-0004 │    73 │ HIGH     │ password_spraying            │ 203.0.113.99    │
│ LS-0005 │    68 │ HIGH     │ command_injection            │ 203.0.113.23    │
└─────────┴───────┴──────────┴──────────────────────────────┴─────────────────┘
```

(Real output from `logsentry samples/ssh_attack.log samples/access.log samples/firewall.log samples/windows_events.jsonl samples/dns_queries.csv --year 2026`, trimmed. In a colour terminal severities are colour-coded.)

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [What it detects](#what-it-detects)
- [Supported inputs](#supported-inputs)
- [Command-line reference](#command-line-reference)
- [Configuration file](#configuration-file)
- [Reports](#reports)
- [Using it in scripts and CI](#using-it-in-scripts-and-ci)
- [Privacy and safe use](#privacy-and-safe-use)
- [Performance](#performance)
- [Limitations](#limitations)
- [Development](#development)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [License](#license)

## Features

- **Many sources, one schema.** Linux auth/syslog, Apache/nginx access logs, iptables/UFW firewall logs, Windows security events (JSON/CSV), generic text, CSV, JSON, JSON Lines, and PCAP/PCAPNG via TShark.
- **18 detection rules** across authentication, privilege, network, web, intelligence and statistics, each with a documented threshold and a recommended response. See [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md).
- **Sequence detection.** Flags a *successful* login that follows a burst of failures from the same address, which is usually the most important finding in an auth log.
- **Risk scoring and ranking.** Score 0-100 from severity, detector confidence, evidence volume and asset value; Low/Medium/High/Critical bands; duplicate alerts merged per source.
- **MITRE ATT&CK mapping and next steps** on every alert.
- **A readable terminal interface:** banner, colour-coded severities, ranked alert table, bar chart, top sources, verbose detail cards. Respects `NO_COLOR`, falls back to ASCII, adapts to terminal width.
- **Self-contained HTML dashboard** (no external resources, all log text escaped, strict content-security policy).
- **Blocklists and critical assets** from plain files; **webhook** notifications for High/Critical alerts.
- **Optional machine learning** (IsolationForest per-IP anomaly detection) via `pip install "logsentry[ml]"`.
- **Evaluation mode:** precision, recall, F1 and false-positive rate against a labelled CSV.
- **Privacy tools:** `--anonymise` replaces IPs and usernames with salted pseudonyms in reports.
- **Script-friendly:** `--json`, `--quiet`, `--fail-on SEVERITY` exit codes, reading from stdin, directories as input.
- **Zero runtime dependencies**, 153 automated tests, CI on Python 3.10 to 3.13.

## Install

Requires **Python 3.10 or newer**. TShark is needed only for `.pcap`, `.pcapng` and `.cap` files.

```bash
git clone https://github.com/Adamss-Reed/LogSentry.git
cd LogSentry
python3 -m pip install .            # adds the `logsentry` command
```

You can also run it without installing: `python3 -m logsentry ...` from the repository folder.

On **Kali / Debian / Ubuntu**, install TShark and (optionally) the machine-learning extra:

```bash
sudo apt update && sudo apt install tshark
python3 -m pip install ".[ml]"      # optional: scikit-learn for --ml
```

If pip refuses with an "externally-managed-environment" message (newer Kali/Debian), use a virtual environment:

```bash
python3 -m venv .venv && . .venv/bin/activate && python -m pip install .
```

## Quick start

```bash
# Analyse a Linux auth log (syslog lines carry no year, so give one)
logsentry /var/log/auth.log --year 2026

# A web access log, with a detail card per alert
logsentry /var/log/apache2/access.log -v

# Several files at once, or a whole folder
logsentry samples/ssh_attack.log samples/access.log --year 2026
logsentry /var/log/ --year 2026

# A packet capture (first 50,000 packets only)
logsentry capture.pcap --packet-limit 50000

# Try every bundled sample
logsentry samples/ --year 2026
```

The `samples/` folder contains synthetic data that exercises every rule. All addresses are from reserved documentation ranges and every name is made up. If `samples/capture_demo.pcap` is missing, regenerate it with `pip install scapy && python3 samples/make_demo_capture.py`.

## What it detects

| Category | Rules |
|---|---|
| Authentication | repeated failed logins, password spraying, **success after repeated failures**, off-hours login |
| Privilege | sudo/su failures, sudoers violations, privileged-group changes (Linux and Windows event IDs) |
| Network | port scan, high packet rate, DNS tunnelling |
| Web | sensitive paths and traversal, SQL injection, cross-site scripting, command injection, Log4Shell, scanner User-Agents, HTTP error bursts |
| Intelligence | blocklisted IPs, critical-asset weighting |
| Statistics | z-score traffic spikes, optional IsolationForest anomaly detection |

List them in your terminal with `logsentry --list-rules`.

## Supported inputs

| Input | Notes |
|---|---|
| `.log`, `.txt` | Syslog / auth.log, Apache & nginx *combined* format, iptables/UFW, ISO-timestamped lines, anything else as generic text |
| `.csv` | One event per row. Recognises columns such as `timestamp`, `src_ip`, `dst_ip`, `event_type`, `message`/`request`, `user`, `status` |
| `.json`, `.jsonl`, `.ndjson` | Objects or arrays. Nested records (such as exported Windows events) are flattened |
| `.pcap`, `.pcapng`, `.cap` | Metadata only (addresses, ports, DNS names, HTTP method/host/URI/User-Agent) through TShark; payloads are not exported |
| Folders | Searched recursively for the types above |
| `-` | Reads a text log from standard input |

## Command-line reference

Run `logsentry --help` for the full list. The most useful options:

| Option | Meaning |
|---|---|
| `-o, --output PREFIX` | Report file prefix (default `reports/logsentry`) |
| `-v, --verbose` | Detail card per alert: ATT&CK, time span, next step, evidence |
| `-q, --quiet` | One summary line |
| `--json` | Machine-readable JSON on stdout, nothing else |
| `--top N` | Alerts shown in the table (default 20) |
| `--min-severity LEVEL` | Only report `low`, `medium`, `high` or `critical` and above |
| `--fail-on LEVEL` | Exit with status **3** when an alert reaches this level |
| `--disable RULE` | Turn a rule off (repeatable) |
| `--config FILE` | Read settings from JSON (command-line flags win) |
| `--blocklist FILE` / `--critical-assets FILE` | IPs or CIDR ranges, one per line, `#` comments allowed |
| `--year YYYY` | Year for syslog lines (default: current year) |
| `--labels FILE` | Evaluate against a labelled CSV |
| `--anonymise` | Pseudonymise IPs and usernames in report files |
| `--webhook URL` | POST a JSON summary of High/Critical alerts |
| `--no-color`, `--no-banner`, `--no-html`, `--no-reports` | Output switches |
| `--ml` | Enable the IsolationForest detector |
| `--list-rules` | Show all rules |

Threshold options and defaults:

| Option | Default | Option | Default |
|---|---:|---|---:|
| `--threshold` | 5 | `--rate-threshold` | 100 |
| `--window` (min) | 5 | `--rate-window` (min) | 1 |
| `--spray-users` | 5 | `--error-threshold` | 20 |
| `--spray-window` (min) | 10 | `--error-window` (min) | 1 |
| `--compromise-failures` | 3 | `--zscore` | 3.0 |
| `--compromise-window` (min) | 10 | `--dns-threshold` | 5 |
| `--port-threshold` | 10 | `--priv-threshold` | 3 |
| `--port-window` (min) | 2 | `--work-hours` (UTC) | 06-22 |

Example: alert after three failed logins in two minutes.

```bash
logsentry samples/auth.log --threshold 3 --window 2
```

Exit codes: `0` success, `1` no usable input, `2` usage or configuration error, `3` an alert reached `--fail-on`, `130` interrupted.

## Configuration file

Every option can live in a JSON file (see [`samples/config.example.json`](samples/config.example.json)):

```json
{
  "threshold": 4,
  "window": 5,
  "work_hours": "06-22",
  "disabled_rules": ["off_hours_login"],
  "blocklist": ["203.0.113.99"]
}
```

```bash
logsentry /var/log/auth.log --config logsentry.json --year 2026
```

Precedence is built-in defaults, then the file, then command-line flags. Unknown keys are rejected so typos do not silently do nothing.

## Reports

For a prefix such as `reports/demo`, LogSentry writes:

| File | Contents |
|---|---|
| `demo_report.html` | Dashboard: totals, severity chart, alert timeline, top sources, expandable alerts, rule coverage |
| `demo_alerts.json` | Full alert details: score, severity, ATT&CK, evidence, event indices |
| `demo_alerts.csv` | Spreadsheet-friendly alert list |
| `demo_events.json` | Every normalised event |
| `demo_parse_errors.json` | Unreadable files, bad lines, detector problems |
| `demo_summary.txt` | Short text summary |
| `demo_evaluation.json` | Metrics, when `--labels` is used |

## Using it in scripts and CI

```bash
# Fail a pipeline when something serious shows up
logsentry build/auth.log --year 2026 --no-reports -q --fail-on high || echo "review needed"

# Feed another tool
logsentry access.log --no-reports --json | jq '.alerts[] | select(.score >= 80) | .title'

# Analyse a compressed log without writing it to disk
zcat /var/log/auth.log.2.gz | logsentry - --year 2026

# Tell a chat channel (Slack/Mattermost/Discord-compatible JSON)
logsentry access.log --webhook https://hooks.example.invalid/XXXX
```

## Evaluating against labelled data

Give LogSentry a CSV with one event per row and a `label` (or `ground_truth`, `is_malicious`) column:

```csv
timestamp,src_ip,event_type,request,label
2026-11-10T09:05:00Z,198.51.100.23,http_request,GET /index.html,benign
2026-11-10T09:06:00Z,198.51.100.23,http_request,GET /.env,malicious
```

```bash
logsentry samples/web.csv --labels samples/web.csv
```

Positive labels: `1`, `true`, `yes`, `malicious`, `positive`, `attack`. Negative: `0`, `false`, `no`, `benign`, `negative`, `normal`. A row counts as detected when at least one alert covers it. **Small synthetic datasets give perfect scores that say nothing about real-world accuracy**; evaluate on your own representative data before trusting the numbers.

## Privacy and safe use

- Only analyse data you own or are authorised to inspect.
- Reports contain IP addresses and raw log lines. Review them, or use `--anonymise`, before sharing. Anonymisation covers IPs and usernames that appear in a structured `user` field; names that appear only in free text cannot be detected.
- Never commit real logs, captures, credentials or generated reports. The included `.gitignore` blocks the common cases.
- Log content is treated strictly as data: it is never executed, never passed to a shell, and is HTML-escaped in the dashboard, which also carries a content-security policy that forbids scripts and network access.
- Network access happens only if you pass `--webhook`.

See [SECURITY.md](SECURITY.md).

## Performance

Measured on one CPU core of a small cloud container (Python 3.12): **350,000 Apache-style log lines (33 MB) were parsed, analysed with all rules, and summarised in about 14 seconds (roughly 24,000 events per second), peaking near 420 MB of memory.** Files are read line by line, but events are held in memory for analysis (about 1 KB each), so very large inputs should be split or filtered first. Packet captures are bounded with `--packet-limit`. These figures depend on your hardware and log format; they are indicative, not a benchmark.

## Limitations

- Offline, file-based analysis. No live monitoring and no automatic blocking.
- Detection is heuristic and threshold-based; expect false positives and false negatives. Thresholds need tuning per environment.
- Plain-text parsing is generic. Source addresses are taken from `from ADDR`, `rhost=`, `SRC=` or the first address on the line, which can be wrong for unusual formats.
- Syslog lines have no year or timezone: LogSentry assumes the year you give (or the current one) and reads times as UTC.
- Native `.evtx` files are not read; export Windows events to JSON or CSV first.
- Encrypted (TLS) traffic hides HTTP details in captures.
- PCAP parsing is tested against a synthetic capture, not against every capture format or malformed file.
- The machine-learning detector is experimental and needs many distinct source addresses to be meaningful.

## Development

```bash
git clone https://github.com/Adamss-Reed/LogSentry.git && cd LogSentry
python3 -m unittest discover -s tests -t . -v      # 153 tests, no extra packages
python3 -m logsentry samples/ --year 2026          # run from source
```

The packet-capture tests run automatically when TShark is installed and are skipped otherwise; the machine-learning tests need scikit-learn. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule.

## Documentation

- [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md): every rule, its thresholds, ATT&CK mapping and scoring
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): pipeline, modules, event schema
- [docs/METHODOLOGY.md](docs/METHODOLOGY.md): the design and evaluation approach, and what is implemented
- [CHANGELOG.md](CHANGELOG.md)

## Roadmap

- Live log tailing as an explicit, opt-in mode
- Native `.evtx` and Zeek/Suricata JSON readers
- Email notifications; SIEM and syslog output
- Per-environment baselining and more rules (impossible travel, lateral movement, beaconing)
- Validation on public benchmark datasets and larger labelled captures

## License

MIT. See [LICENSE](LICENSE).
