"""Offline production-build fixtures for the network page. No GitHub calls or live nodes."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import network_matrix as matrix


class NetworkMatrixTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tags = self.root / "published"
        self.tags.write_text("")
        self.spec = self.root / "specs/telos.toml"
        self.spec.parent.mkdir()
        self.chain_id = "a" * 64
        self.spec.write_text(f'''[network]
chain_id = "{self.chain_id}"
[timing]
block_interval_ms = 500
[identity]
system_account = "eosio"
''')
        self.reports = self.root / matrix.REPORTS
        self.reports.parent.mkdir(parents=True)
        self.report = {
            "name": "Telos", "type": "Mainnet", "reviewed": "2026-12-12",
            "checks": dict.fromkeys(matrix.CHECKS, "unknown"),
            "fingerprint": matrix.read_specs({"telos.toml": self.spec.read_text()})["telos"]["fingerprint"],
            "sources": {"Report": "https://example.org"},
        }
        self.report["checks"]["sync"] = "partial"
        self.report["note"] = "Snapshot test <only>"
        self.directory = self.reports.with_name("networks.json")
        self.directory.write_text("[]")
        self.log = self.root / "CHANGELOG.md"
        self.log.write_text("## [Unreleased]\n")
        self.git("init", "-q")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                       cwd=self.root, check=True)

    def release(self, number):
        version = f"0.1.0-beta.{number}"
        self.log.write_text(f"## [{version}] - 2026-12-12\n" + self.log.read_text())
        self.git("add", "specs", "tools", "CHANGELOG.md")
        self.git("commit", "-qm", version)
        self.git("tag", f"v{version}")
        self.tags.write_text(self.tags.read_text() + f"v{version}\n")

    def build(self):
        return matrix.build_matrix(self.root, self.tags)

    def test_publish_uses_tagged_specs_and_preserves_earlier_results(self):
        self.release(1)  # predates the registry
        self.reports.write_text(json.dumps({"telos": self.report}))
        self.release(2)
        self.report["checks"]["sync"] = "verified"
        self.reports.write_text(json.dumps({"telos": self.report}))
        self.release(3)
        self.log.write_text("## [0.1.0-beta.4] - 2026-12-14\n" + self.log.read_text())
        self.spec.write_text(self.spec.read_text().replace("500", "400"))
        data = self.build()
        self.assertEqual(data["release"], "v0.1.0-beta.3")
        self.assertEqual(data["profiles"][0]["checks"]["sync"], "verified")
        self.assertEqual([d["reviewed"] for d in data["history"]], [None, 1, 1])
        self.assertEqual([d["verified"] for d in data["history"]], [None, 0, 1])
        self.assertIn("Partial → Verified", data["history"][-1]["changes"][0])
        page = matrix.render_matrix(TOOLS.parent, data)
        self.assertIn("Snapshot test &lt;only&gt;", page)
        self.assertIn("blob/v0.1.0-beta.3/specs/telos.toml", page)
        self.assertNotIn("beta.4", page)
        self.assertIn("changed", matrix.build_matrix(self.root, None)["profiles"][0]["note"])

    def test_new_profile_moves_from_directory_without_inheriting_results(self):
        self.reports.write_text("{}")
        self.spec.rename(self.spec.with_name("example-testnet.toml"))
        self.directory.write_text(json.dumps([{
            "name": "Example", "slug": "example", "chain_id": self.chain_id,
            "sources": {"Example": "https://example.org"},
        }]))
        self.release(1)
        data = self.build()
        self.assertEqual(data["other"], [])
        row = data["profiles"][0]
        self.assertEqual(row["type"], "Testnet")
        self.assertEqual(set(row["checks"].values()), {"unknown"})

    def test_published_prerelease_without_changelog_beats_reuploaded_older_tag(self):
        self.reports.write_text("{}")
        self.release(9)
        self.release(10)
        self.log.write_text("## [Unreleased]\n")
        self.tags.write_text("v0.1.0-beta.10\nv0.1.0-beta.9\nunrelated-tag\n")
        self.assertEqual(self.build()["release"], "v0.1.0-beta.10")

    def test_comment_edit_preserves_review_but_profile_change_retires_it(self):
        self.reports.write_text(json.dumps({"telos": self.report}))
        self.spec.write_text("# new comment\n" + self.spec.read_text())
        self.release(1)
        self.assertEqual(self.build()["profiles"][0]["checks"]["sync"], "partial")
        self.spec.write_text(self.spec.read_text().replace("500", "400"))
        self.release(2)
        data = self.build()
        self.assertEqual(set(data["profiles"][0]["checks"].values()), {"unknown"})
        self.assertEqual(data["history"][-1]["reviewed"], 0)
        self.assertIn("Updated Telos Mainnet profile", data["history"][-1]["changes"])

    def test_fail_closed(self):
        self.reports.write_text("{}")
        with self.assertRaisesRegex(ValueError, "No matching release"):
            self.build()
        for key, value in [("sources", {}), ("sources", {"x": "javascript:void(0)"}),
                           ("checks", {}), ("checks", {**self.report["checks"], "sync": "ready"})]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                matrix.read_reports(json.dumps({"telos": {**self.report, key: value}}))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            matrix.read_specs({"a.toml": self.spec.read_text(), "b.toml": self.spec.read_text()})
