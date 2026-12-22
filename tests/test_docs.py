import re
import unittest
from pathlib import Path

from logsentry import __version__
from logsentry.rules import RULES

ROOT = Path(__file__).resolve().parents[1]


class DocumentationTests(unittest.TestCase):
    def test_every_rule_is_documented(self):
        page = (ROOT / "docs" / "DETECTION_RULES.md").read_text(encoding="utf-8")
        for name in RULES:
            self.assertIn(f"`{name}`", page, f"{name} missing from docs/DETECTION_RULES.md")

    def test_readme_rule_count_matches_code(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(RULES)} transparent detection rules", readme)
        self.assertIn(f"{len(RULES)} rules", (ROOT / "docs" / "DETECTION_RULES.md").read_text(encoding="utf-8"))

    def test_version_is_consistent(self):
        self.assertIn(f"## {__version__}", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIn(f"v{__version__}", (ROOT / "README.md").read_text(encoding="utf-8"))

    def test_relative_links_resolve(self):
        for doc in [ROOT / "README.md", *(ROOT / "docs").glob("*.md"), ROOT / "CONTRIBUTING.md"]:
            for target in re.findall(r"\]\(([^)#:]+?)(?:#[^)]*)?\)", doc.read_text(encoding="utf-8")):
                self.assertTrue((doc.parent / target).exists(), f"{doc.name}: broken link {target}")


if __name__ == "__main__":
    unittest.main()
