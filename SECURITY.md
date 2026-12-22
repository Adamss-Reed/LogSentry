# Security Policy

## Intended use

LogSentry is a defensive, offline analysis tool. Only analyse files and captures that you own or are authorised to inspect.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using GitHub's "Report a vulnerability" feature on the repository's Security tab (private vulnerability reporting), rather than a public issue. Include the LogSentry version, a description, and a minimal, anonymised reproduction. Do not include real credentials or personal data.

## Threat model

LogSentry parses **untrusted text**: log files may be attacker-influenced, since attackers control things like User-Agent strings and request paths. The design assumes that.

| Concern | Mitigation |
|---|---|
| Code execution from log content | Log text is never evaluated or executed |
| Shell injection | TShark is started with an argument list, never through a shell; file names are passed as arguments |
| Script injection into reports | The HTML dashboard escapes all log-derived text and sets a content-security policy (`default-src 'none'`), so scripts and network requests are blocked even if escaping failed |
| Resource exhaustion | Packet captures can be bounded (`--packet-limit`, `--pcap-timeout`); files are read line by line; the statistical rule caps its time series |
| Outbound network | Only when `--webhook` is given, and only `http(s)` URLs are accepted |
| Sensitive data in reports | Reports contain IPs and raw log lines. `--anonymise` pseudonymises IPs and structured usernames; review before sharing |
| Secrets in the repository | `.gitignore` excludes reports, real logs, captures and `.env` files |

## Out of scope

LogSentry does not authenticate users, encrypt reports, or protect the machine it runs on. Store reports securely and restrict access to them.
