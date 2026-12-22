# Architecture

```
 files / folders / stdin
          |
     parsers.py  ----- text, Apache, syslog, firewall, CSV, JSON, PCAP (TShark)
          |
      events.py  ----- common event schema, field enrichment, type inference
          |
       rules.py  ----- 14 detector functions -> raw alerts   (+ anomaly.py, optional)
          |
     scoring.py  ----- group duplicates, 0-100 score, ATT&CK, evidence, IDs
          |
 ui.py | reporting.py | html_report.py | notify.py | privacy.py
```

## Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Argument parsing, input expansion, orchestration, exit codes |
| `config.py` | `Config` dataclass, validation, JSON config and list-file loading |
| `parsers.py` | One reader per input type; syslog/Apache time parsing |
| `events.py` | `make_event`, field aliases, event-type inference, event predicates |
| `rules.py` | `RULES` registry (metadata), detector functions, `run_detections` |
| `anomaly.py` | Optional IsolationForest detector (needs scikit-learn) |
| `scoring.py` | Alert grouping, scoring, severity bands, ranking |
| `pipeline.py` | `analyse()` and the `AnalysisResult` container |
| `evaluation.py` | Precision/recall/F1/false-positive rate against labelled CSV |
| `reporting.py`, `html_report.py` | File reports and the HTML dashboard |
| `ui.py` | Terminal interface (colour, tables, charts, cards) |
| `privacy.py` | Salted pseudonymisation of IPs and usernames |
| `notify.py` | Webhook payload and POST |
| `utils.py` | Time/IP parsing, entropy, small helpers |

Only the standard library is used at runtime.

## The event schema

Every record becomes a dictionary with seven fields, so rules only ever deal with one structure:

| Field | Meaning |
|---|---|
| `timestamp` | UTC ISO-8601 text such as `2026-11-10T09:01:10Z`, or `null` |
| `src_ip` / `dst_ip` | Validated IPv4/IPv6 address, or `null` |
| `event_type` | `failed_login`, `login_success`, `invalid_user`, `http_request`, `dns_query`, `tcp_packet`, `udp_packet`, `firewall_deny`, `firewall_allow`, `group_membership_change`, `log_event`, ... |
| `raw` | The original line or record text (kept as evidence) |
| `fields` | Details: `line_number`, `user`, `http_method`, `http_uri`, `http_status`, `user_agent`, `src_port`, `dst_port`, `dns_query`, `event_id`, plus every original column for structured input |
| `source` | File the event came from |

The parser extracts `user`, `http_*`, ports and `dns_query` into canonical keys using a table of aliases (`FIELD_ALIASES` in `events.py`), so a CSV column called `Status`, `status_code` or `sc-status` all end up as `http_status`.

## Alerts

A detector returns raw alerts: `rule`, `title`, `src_ip`, `timestamp`, `description`, `event_indices`, plus rule-specific extras. `scoring.finalise` then adds `id`, `score`, `severity`, `confidence`, `mitre`, `recommendation`, `evidence` (up to three raw lines), `first_seen`, `last_seen` and `occurrences`.

## Adding a detection rule

1. Add a `RuleInfo` entry to `RULES` in `rules.py` (name, title, summary, base score, confidence, ATT&CK ID, recommendation, category).
2. Write a detector `def detect_x(events, cfg) -> list[Alert]` that calls `build_alert("your_rule", ip, timestamp, description, [event indices])`.
3. Register it in the `DETECTORS` list.
4. If it needs a threshold, add a field to `Config` and a flag in `cli.build_parser` / `cli.make_config`.
5. Add positive **and** negative tests in `tests/test_rules.py`, and a line in the synthetic samples if useful.
6. Regenerate or update `docs/DETECTION_RULES.md`. A test fails if a rule is missing from that page.

Helpers: `sliding_window` (count events in a rolling window), `distinct_window` (count distinct values, e.g. ports or usernames), and the predicates in `events.py` (`is_failed_login`, `is_packet_event`, ...). Note that `sliding_window` yields a live deque: copy what you need before advancing.

## Design choices

- **Transparent rules over opaque models**, so an analyst can see exactly why something alerted.
- **One shared schema**, so a rule written once works for text logs, CSV, JSON and packets.
- **Fail soft:** a bad line, file or detector is recorded in the problems report and the run continues.
- **No shell, no eval:** TShark is invoked with an argument list; log content is never executed.
- **Dependency-free core** so it runs anywhere Python does, including locked-down Kali VMs.
