# Detection rules

LogSentry ships 18 rules. All but the optional machine-learning rule are transparent: a threshold, a pattern or a sequence you can read in [`logsentry/rules.py`](../logsentry/rules.py).
This page is generated from the rule registry; run `logsentry --list-rules` for the same list in your terminal. Turn any rule off with `--disable RULE`.

## How alerts are scored

Every alert gets a **risk score from 0 to 100**:

```
score = base_score x (0.6 + 0.4 x confidence) x asset_multiplier + evidence_bonus
```

- **base_score** - how serious the behaviour is (table below).
- **confidence** - how reliable the detector is (0 to 1). Signature and sequence rules score higher than statistical ones.
- **asset_multiplier** - 1.15 when the alert touches an address listed in `--critical-assets`, otherwise 1.0.
- **evidence_bonus** - up to +10 for alerts backed by many events (logarithmic).

| Score | Severity |
|---:|---|
| 80-100 | Critical |
| 60-79 | High |
| 30-59 | Medium |
| 0-29 | Low |

Alerts with the same rule and source are merged into one alert (with an occurrence count) to avoid alert fatigue. ATT&CK IDs are suggested mappings to help with triage, not a guarantee of the technique used.

## Authentication

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `repeated_failed_logins` | Many failed logins from one source IP inside a rolling window. | 70 | 0.80 | T1110.001 | `--threshold` (5), `--window` (5 min) |
| `password_spraying` | One source IP trying many different usernames in a short time. | 75 | 0.80 | T1110.003 | `--spray-users` (5), `--spray-window` (10 min) |
| `login_success_after_failures` | A login succeeded from an IP that had just failed several times (sequence rule). | 90 | 0.85 | T1078 | `--compromise-failures` (3), `--compromise-window` (10 min) |
| `off_hours_login` | A successful login outside the configured working hours (UTC). | 25 | 0.40 | T1078 | `--work-hours` (06-22 UTC, or `off`) |

**Recommended response**

- `repeated_failed_logins`: Block or rate-limit the source, enforce MFA, and review the targeted accounts.
- `password_spraying`: Block the source, check which usernames exist, and enforce MFA and lockout policy.
- `login_success_after_failures`: Treat the account as compromised: reset credentials, revoke sessions, review activity.
- `off_hours_login`: Confirm with the account owner that the login was expected.

## Privilege

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `privilege_escalation` | Sudo/su failures, sudoers violations, or additions to privileged groups. | 70 | 0.70 | T1548.003 | `--priv-threshold` (3), weak indicators only; strong indicators always alert |

**Recommended response**

- `privilege_escalation`: Verify the change was authorised; review the user's recent commands and group membership.

## Network

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `possible_port_scan` | One source touching many distinct destination ports quickly. | 55 | 0.70 | T1046 | `--port-threshold` (10 ports), `--port-window` (2 min) |
| `high_packet_rate` | An unusually large number of packets from one source in a rolling window. | 50 | 0.60 | T1498 | `--rate-threshold` (100), `--rate-window` (1 min) |
| `dns_tunnelling` | Many unusually long or high-entropy DNS query names from one host. | 65 | 0.60 | T1071.004 | `--dns-threshold` (5 names) |

**Recommended response**

- `possible_port_scan`: Block or monitor the source and confirm exposed services are intentional.
- `high_packet_rate`: Check for flooding or scanning; apply rate limits or upstream filtering.
- `dns_tunnelling`: Inspect the queried domain, check the host for malware and restrict DNS egress.

## Statistical

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `traffic_spike` | A minute whose event count is far above the dataset's mean (z-score). | 40 | 0.50 | T1498 | `--zscore` (3.0); needs at least 10 minutes of data and 50 events in the spike minute |
| `ml_anomalous_source` | An IsolationForest model flags this source's behaviour as unusual versus its peers. | 40 | 0.50 | - | `--ml` (needs scikit-learn and at least 20 source IPs) |

**Recommended response**

- `traffic_spike`: Inspect the busiest source and event types in that minute.
- `ml_anomalous_source`: Review the source's activity; treat as a lead, not as evidence.

## Web

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `suspicious_http_path` | Requests for admin panels, configuration/secret files or path traversal. | 45 | 0.60 | T1595.003 | fixed indicator list (`SUSPICIOUS_PATHS` in `rules.py`) |
| `sql_injection` | SQL injection signatures in a web request. | 70 | 0.75 | T1190 | fixed signatures (`WEB_SIGNATURES` in `rules.py`) |
| `cross_site_scripting` | Script or event-handler payloads in a web request. | 55 | 0.65 | T1190 | fixed signatures (`WEB_SIGNATURES`) |
| `command_injection` | Shell metacharacters followed by system commands in a web request. | 75 | 0.75 | T1059 | fixed signatures (`WEB_SIGNATURES`) |
| `log4shell_exploit` | A ${jndi:...} lookup string, as used against vulnerable Log4j versions. | 85 | 0.85 | T1190 | fixed signature (`WEB_SIGNATURES`) |
| `scanner_user_agent` | A request whose User-Agent names a well-known scanning or attack tool. | 45 | 0.90 | T1595.002 | fixed tool list (`SCANNER_UA_RE`) |
| `http_error_burst` | Many 4xx responses to one source in a short time (directory brute forcing). | 50 | 0.65 | T1595.003 | `--error-threshold` (20), `--error-window` (1 min) |

**Recommended response**

- `suspicious_http_path`: Confirm these paths are not exposed; block repeat offenders.
- `sql_injection`: Review the application's input handling and confirm queries are parameterised.
- `cross_site_scripting`: Check output encoding and Content-Security-Policy for the affected page.
- `command_injection`: Check whether the parameter reaches a shell; block the source and review the host.
- `log4shell_exploit`: Confirm Log4j is patched, and look for outbound LDAP/RMI/DNS connections.
- `scanner_user_agent`: Block the source unless this is an authorised assessment.
- `http_error_burst`: Rate-limit or block the source; check for exposed paths it did find.

## Intelligence

| Rule | What it looks for | Base | Conf. | ATT&CK | Tuning |
|---|---|---:|---:|---|---|
| `blocklisted_ip` | A source or destination address that is on your supplied blocklist. | 80 | 0.90 | - | `--blocklist FILE` |

**Recommended response**

- `blocklisted_ip`: Investigate the host's activity and block the address at the perimeter.

## Known limits

- Thresholds are starting points; tune them per environment (see `--config`).
- Web signatures match patterns, not intent: a security blog post about `UNION SELECT` in a URL will match. Expect some false positives.
- `/admin` style paths are common legitimate pages; the rule scores them as Medium so they sort below real attacks.
- Source addresses behind a proxy, NAT or load balancer may all look like one host unless your log records the forwarded address.
- The off-hours rule reads timestamps as UTC; adjust `--work-hours` for your timezone.
- Some systems log one failed login as two lines (for example `Failed password` and a PAM `authentication failure`), which doubles the count. Raise `--threshold` if you see this.
