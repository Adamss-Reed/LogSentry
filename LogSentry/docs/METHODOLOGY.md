# Methodology

LogSentry follows a practical, iterative design-and-evaluate approach: build in small stages, test each stage before the next. This page describes the design, maps each planned capability to what the code does today, and is explicit about what is **not** done.

## Objectives

1. Ingest logs from several sources (Linux authentication, web servers, firewalls, Windows events, packet captures) into one consistent format.
2. Detect known attack patterns with transparent, rule-based logic.
3. Flag unusual behaviour with lightweight statistical and (optional) machine-learning methods.
4. Rank alerts by severity so analysts look at the most important ones first.
5. Measure accuracy and performance with repeatable metrics.

## The six-stage pipeline

| Stage | Purpose | Code |
|---|---|---|
| Collect | Read files, folders or standard input | `cli.py` (`expand_inputs`, `collect`) |
| Parse | Extract fields from each raw line or record | `parsers.py` |
| Normalise | Convert to one schema, UTC time, validated IPs | `events.py` |
| Detect | Apply rules, sequences, statistics and optional ML | `rules.py`, `anomaly.py` |
| Score | Combine evidence into a 0-100 risk score, group duplicates | `scoring.py` |
| Report | Terminal UI, JSON, CSV, text, HTML, webhook | `ui.py`, `reporting.py`, `html_report.py`, `notify.py` |

Each stage does one job and hands clean output to the next, which keeps the code easy to test and extend. Lines that fail to parse are recorded in the parse-error report instead of being dropped, so evidence is never silently lost.

## Phases and their status

| Phase | Planned | Status |
|---|---|---|
| 1. Requirements and threat scoping | Brute force, credential misuse, privilege escalation, port scanning, web attacks, each mapped to evidence and to MITRE ATT&CK | **Done.** 18 rules, each with an ATT&CK mapping ([DETECTION_RULES.md](DETECTION_RULES.md)) |
| 2. Data collection | Lab logs, public benchmarks (e.g. LogHub), injected synthetic attacks | **Partly done.** Synthetic samples for every rule are included. Public benchmark datasets are **not** bundled or evaluated yet |
| 3. Parsing and normalisation | One parser per source, shared schema | **Done** for auth/syslog, Apache/nginx combined, iptables/UFW, Windows events (JSON/CSV), generic text, CSV, JSON/JSONL and PCAP. Native `.evtx` is not read |
| 4. Detection engine | Thresholds in sliding windows, sequence matching, signatures, z-score, Isolation Forest | **Done.** Isolation Forest is optional (`--ml`) and experimental |
| 5. Risk scoring and alerting | 0-100 score from severity, confidence and asset value; Low to Critical; grouping | **Done** |
| 6. Reporting and visualisation | CSV/JSON, HTML dashboard, optional notifications | **Done**, with two deliberate differences: the dashboard uses inline SVG instead of Matplotlib/Plotly/Jinja2 (keeping the tool dependency-free), and notifications use webhooks only. Email is not implemented |

## Core algorithm

1. Load configuration (defaults, then `--config`, then command-line flags).
2. For each input (file, folder or standard input), read it line by line.
3. Match the line against the parser for its format.
4. If parsing fails, record the problem and continue.
5. Convert the fields into the common event schema (UTC time, validated IPs, extracted user, status, URI, ports).
6. For each rule, group relevant events per source (IP, or account where noted) and slide a time window over them.
7. Record an alert whenever a rule's condition is met.
8. Optionally build per-IP features and run the Isolation Forest.
9. Merge duplicate alerts (same rule and source) and compute each alert's risk score.
10. Sort by score; write the terminal view and the reports.
11. Send a webhook for alerts at or above the chosen severity.

The sliding window keeps only events inside the window, so a handful of failed logins spread over a day is ignored while the same number in a few minutes is flagged. The brute-force rule in code:

```python
for stamp, recent in sliding_window(records, minutes(cfg.window)):
    if len(recent) >= cfg.threshold:      # ">=", not "==": long attacks still alert
        ...
```

## Risk scoring

```
score = base_score x (0.6 + 0.4 x confidence) x asset_multiplier + evidence_bonus
```

`base_score` is how severe the behaviour is, `confidence` how trustworthy the detector is, `asset_multiplier` is 1.15 for addresses you list as critical, and `evidence_bonus` (up to +10) grows with the number of supporting events. Bands: 80-100 Critical, 60-79 High, 30-59 Medium, 0-29 Low. The weights are judgement calls, documented and easy to change in `rules.py`; they have not been calibrated against a real incident dataset.

## Testing and evaluation

- **Unit and integration tests** (153): every parser, every rule (positive and negative cases), scoring, grouping, reports, HTML escaping, anonymisation, the CLI, the terminal interface at several widths, the webhook (against a local server), the ML detector, and a real packet capture through TShark.
- **Labelled evaluation** (`--labels`): precision, recall, F1 and false-positive rate. The bundled `samples/web.csv` scores 1.0 across the board; that only shows the rules work on a tiny synthetic file and says nothing about real traffic.
- **Throughput:** events per second is reported on every run. See the README for a measured figure and its caveats.

### How to evaluate properly on your own data

1. Collect representative logs (with permission) and label a sample of events benign or malicious.
2. **Split the data.** Tune thresholds on one part, then confirm on a separate part so you are not fitting your own test set.
3. Run `logsentry data.csv --labels data.csv` for each configuration and compare precision, recall and false-positive rate.
4. Review a sample of alerts by hand to confirm they make sense to an analyst.

Automated threshold tuning and a train/test split helper are **not** implemented.

## Ethical and security considerations

- Use only logs you own or are authorised to analyse; anonymise data you share (`--anonymise`).
- Run attack simulations only in an isolated lab, never against live or third-party systems.
- The tool validates its inputs, never executes log content, and escapes it in HTML. See [SECURITY.md](../SECURITY.md).
- Limitations are documented honestly: false positives and missed attacks are expected, thresholds need tuning per environment, and statistical and ML detectors depend on the quality of the baseline data.

## Known gaps and future work

Live tailing; native `.evtx`, Zeek and Suricata readers; email notifications; a threshold-tuning helper; validation on public benchmark datasets; SIEM integration and threat-intelligence feeds beyond a plain blocklist; automated response actions.
