# Contributing

Thanks for helping improve LogSentry.

## Ground rules

- **Never include real data.** No real logs, captures, IP addresses, usernames, credentials or personal details in issues, commits or tests. Use reserved documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and made-up names.
- Keep the core **dependency-free** (standard library only). Optional features may use extras, as `--ml` does with scikit-learn.
- Prefer transparent rules over clever ones: every alert should be explainable in a sentence.

## Setup

```bash
git clone https://github.com/Adamss-Reed/LogSentry.git
cd LogSentry
python3 -m unittest discover -s tests -t . -v
```

## Adding or changing a rule

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#adding-a-detection-rule). Every rule needs at least one test that alerts and one that stays quiet on look-alike benign input.

## Pull requests

1. Keep changes focused; update tests and docs with the code.
2. Run the full test suite and `python3 -m compileall -q logsentry tests`.
3. Describe what you changed and how you tested it.
4. Add a line to `CHANGELOG.md`.

Security issues: please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
