# Changelog

## 2.0.0

A ground-up evolution of the first prototype into a packaged, tested command-line tool.

### Added
- 14 new detection rules (18 in total): password spraying, success-after-failures sequence, off-hours logins, privilege escalation, SQL injection, XSS, command injection, Log4Shell, scanner User-Agents, HTTP error bursts, DNS tunnelling, statistical traffic spikes, blocklisted IPs and an optional IsolationForest detector.
- Risk scoring (0-100) with Low/Medium/High/Critical bands, alert grouping, MITRE ATT&CK mapping, recommended next steps and evidence lines.
- New terminal interface: banner, colour-coded severities, ranked alert table, severity chart, top sources, verbose detail cards; honours `NO_COLOR`, ASCII fallback, adapts to terminal width.
- Self-contained HTML dashboard with a strict content-security policy.
- Parsers for Apache/nginx combined logs, syslog (with year handling), iptables/UFW firewall logs and nested Windows event JSON; folder and standard-input support.
- `--config` JSON files, `--blocklist`, `--critical-assets`, `--disable`, `--min-severity`, `--fail-on` exit codes, `--json`, `--quiet`, `--verbose`, `--anonymise`, `--webhook`, `--list-rules`, independent windows for every rule.
- Proper Python package with a `logsentry` command, GitHub Actions CI (Python 3.10-3.13), issue templates, 153 tests including a real packet-capture test.
- Documentation: detection rules, architecture, methodology.

### Changed
- Package layout (`logsentry/` modules) instead of a single script.
- Failed-login source is read from `from ADDR` / `rhost=` rather than assuming the first IP on the line.
- Sensitive-path matching is segment-aware (`/administrator-guide` no longer matches `/admin`) and decodes double-encoded input.
- Failed-login rule triggers at `>= threshold` (it previously fired only when the count equalled the threshold, so long attacks could be missed).
- Duplicate alerts for the same rule and source are merged.
- Evaluation note clarifies that tiny synthetic datasets do not predict real-world accuracy.
- Alert time ranges reflect the evidence events, not only the moment a threshold was crossed.

### Fixed
- Invalid-user lines no longer double-count as failed logins.
- A detector that raises an exception is reported in the problems list instead of stopping the run.

### Verified
- Packet-capture analysis, previously untested, now runs end to end against a synthetic capture through TShark.
