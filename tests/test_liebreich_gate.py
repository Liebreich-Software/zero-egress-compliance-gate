"""Comprehensive test suite for Liebreich Zero-Egress Security & EU Compliance Gate.

Includes positive controls (intentionally vulnerable fixtures caught RED),
negative controls (clean/hardened fixtures pass GREEN), RFC 8032 Ed25519
cryptographic verification, tamper-detection, and CLI/SARIF integration checks.
Compatible with both `pytest -v` and `python3 -m unittest -v`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

import liebreich_gate as gate  # noqa: E402


class TestZeroEgressAndCrypto(unittest.TestCase):
    def test_pure_stdlib_zero_network_imports(self) -> None:
        source = (SRC_DIR / "liebreich_gate.py").read_text(encoding="utf-8")
        forbidden_imports = ("import urllib", "import http.client", "import socket", "import requests", "import httpx")
        for mod in forbidden_imports:
            self.assertNotIn(mod, source, f"Scanner must remain 100% zero-egress (found {mod})")

    def test_rfc8032_ed25519_test_vector_1(self) -> None:
        # RFC 8032 Section 7.1 TEST 1 (empty message)
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expected_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        pub, sig = gate.ed25519_sign(seed, b"")
        self.assertEqual(pub, expected_pub)
        self.assertEqual(sig, expected_sig)
        self.assertTrue(gate.ed25519_verify(pub, b"", sig))
        self.assertFalse(gate.ed25519_verify(pub, b"tampered", sig))

    def test_ed25519_cross_check_cryptography_if_available(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("cryptography package not installed")
        seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        msg = b"liebreich-dora-audit-receipt-test"
        pub, sig = gate.ed25519_sign(seed, msg)

        priv = Ed25519PrivateKey.from_private_bytes(seed)
        self.assertEqual(pub, priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        priv.public_key().verify(sig, msg)


class TestPositiveControlsVulnerableFixtures(unittest.TestCase):
    def test_secrets_caught_and_redacted_in_all_outputs(self) -> None:
        aws_key = "AKIA" + "Z9X8C7V6B5N4M3K2"
        gh_pat = "ghp_" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI"
        stripe_key = "sk_live_" + "51H8xY9zA2bC4dE6fG8hJ0kL2mN"
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        db_pw = "Tr0ub4dor&3!ProdSecret"
        db_url = "postgresql" + f"://appuser:{db_pw}@db.internal:5432/prod"
        jwt_tok = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text("Report to security@example.com\n", encoding="utf-8")
            (root / "app.py").write_text(
                "\n".join(
                    [
                        f'AWS = "{aws_key}"',
                        f'GH = "{gh_pat}"',
                        f'STRIPE = "{stripe_key}"',
                        f'PEM = "{pem_hdr}"',
                        f'DB = "{db_url}"',
                        f'JWT = "{jwt_tok}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            report = gate.scan_repository(root, fail_on="high")
            self.assertEqual(report.decision, "FAIL")
            rule_ids = {f.rule_id for f in report.findings}
            self.assertTrue({"LSEC-001", "LSEC-002", "LSEC-003", "LSEC-004"}.issubset(rule_ids))

            sarif = gate.build_sarif(report)
            sarif_str = json.dumps(sarif)
            summary_str = gate.build_markdown_summary(report)
            receipt = gate.build_evidence_receipt(
                report,
                sarif_bytes=sarif_str.encode("utf-8"),
                summary_bytes=summary_str.encode("utf-8"),
            )
            receipt_str = json.dumps(receipt)

            # Critical invariant: raw secrets must NEVER leak into SARIF, summary, or evidence JSON
            for raw_secret in (aws_key, gh_pat, stripe_key, db_pw, jwt_tok):
                self.assertNotIn(raw_secret, sarif_str)
                self.assertNotIn(raw_secret, summary_str)
                self.assertNotIn(raw_secret, receipt_str)

    def test_security_invariant_rules_positive_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text("Contact: security@liebreich.local\n", encoding="utf-8")
            (root / "vuln.py").write_text(
                "\n".join(
                    [
                        "import hashlib, subprocess, tarfile, requests",
                        "r = requests.get('http://169.254." + "169.254/latest/meta-data/', verify=False)",
                        "tarfile.open('bundle.tar').extractall('/tmp/out')",
                        "subprocess.run(cmd, shell=True)",
                        "eval(user_expr)",
                        "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
                        "digest = hashlib.md5(password.encode()).hexdigest()",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "client.go").write_text(
                "\n".join(
                    [
                        "package main",
                        "var cfg = tls.Config{InsecureSkipVerify: true}",
                        "func extract(dest string, headerName string) string {",
                        "    return filepath.Join(dest, headerName)",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "ui.tsx").write_text(
                "export const X = ({html}: any) => <div dangerouslySetInnerHTML={{__html: html}} />;\n",
                encoding="utf-8",
            )

            report = gate.scan_repository(root, fail_on="high")
            self.assertEqual(report.decision, "FAIL")
            rule_ids = {f.rule_id for f in report.findings}
            for expected in ("LINV-001", "LINV-002", "LINV-003", "LINV-004", "LINV-005"):
                self.assertIn(expected, rule_ids, f"Missing expected invariant rule {expected}")

    def test_eu_compliance_rules_positive_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing SECURITY.md (LEUC-001)
            # Missing lockfile for package.json (LEUC-002)
            (root / "package.json").write_text('{"name": "demo", "dependencies": {"openai": "^4.0.0"}}\n', encoding="utf-8")
            # Unpinned action + event injection + write-all (LEUC-003)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "\n".join(
                    [
                        "on: pull_request",
                        "permissions: write-all",
                        "jobs:",
                        "  build:",
                        "    runs-on: ubuntu-latest",
                        "    steps:",
                        "      - uses: actions/checkout@v4",
                        "      - run: echo ${{ github.event.pull_request.title }}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # AI usage without Art. 50/27 provenance markers (LEUC-004)
            (root / "ai_worker.py").write_text("import openai\nclient = openai.OpenAI()\n", encoding="utf-8")

            report = gate.scan_repository(root, fail_on="medium")
            self.assertEqual(report.decision, "FAIL")
            rule_ids = {f.rule_id for f in report.findings}
            for expected in ("LEUC-001", "LEUC-002", "LEUC-003", "LEUC-004"):
                self.assertIn(expected, rule_ids, f"Missing expected EU compliance rule {expected}")


class TestNegativeControlsCleanFixtures(unittest.TestCase):
    def test_clean_hardened_repo_passes_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text(
                "# Security Policy\n\nReport vulnerabilities to security@liebreich.example.\n",
                encoding="utf-8",
            )
            (root / "AI_INVENTORY.md").write_text(
                "# AI Inventory\n\nEU AI Act Art. 50 transparency & Art. 27 impact log maintained.\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text('[project]\nname = "clean-app"\n', encoding="utf-8")
            (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")

            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "\n".join(
                    [
                        "on: pull_request",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  test:",
                        "    runs-on: ubuntu-latest",
                        "    steps:",
                        "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
                        "      - env:",
                        "          PR_TITLE: ${{ github.event.pull_request.title }}",
                        '        run: printf "%s\\n" "$PR_TITLE"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Hardened code + placeholders + RegExp.exec + usedforsecurity=False + parameterized SQL
            (root / "service.py").write_text(
                "\n".join(
                    [
                        "import hashlib, os, tarfile, requests",
                        "import openai",
                        "API_KEY = os.environ.get('OPENAI_API_KEY', 'YOUR_API_KEY_PLACEHOLDER')",
                        "DB_URL = 'postgresql://app:${DB_PASS}@localhost:5432/app'",
                        "r = requests.get('https://api.example.com/health', verify=True, timeout=5)",
                        "with tarfile.open('safe.tar') as tf:",
                        "    tf.extractall('/tmp/safe', filter='data')",
                        "checksum = hashlib.md5(b'etag', usedforsecurity=False).hexdigest()",
                        "cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))",
                        "client.query(f'/v1/items/{item_id}')",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "parser.ts").write_text(
                "export const m = /abc/.exec('abcdef');\n",
                encoding="utf-8",
            )
            (root / "archive.go").write_text(
                "\n".join(
                    [
                        "package main",
                        "func safeJoin(dest, name string) (string, error) {",
                        "    target := filepath.Join(dest, name)",
                        "    rel, err := filepath.Rel(dest, target)",
                        "    if err != nil || strings.HasPrefix(rel, \"..\") { return \"\", err }",
                        "    return target, nil",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Fixture directory secrets suppressed by default
            fix_dir = root / "tests" / "fixtures"
            fix_dir.mkdir(parents=True)
            (fix_dir / "sample.py").write_text(
                'TEST_PAT = "' + "ghp_" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI" + '"\n',
                encoding="utf-8",
            )

            report = gate.scan_repository(root, fail_on="low", include_fixtures=False)
            self.assertEqual(report.findings, [], f"Expected zero findings, got: {report.findings}")
            self.assertEqual(report.decision, "PASS")

            # Verify include_fixtures=True catches the fixture secret
            report_with_fix = gate.scan_repository(root, fail_on="high", include_fixtures=True)
            self.assertEqual(report_with_fix.decision, "FAIL")
            self.assertEqual(report_with_fix.counts["HIGH"], 1)

    def test_symlink_escape_is_safely_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            outside_secret = Path(outside) / "leak.py"
            outside_secret.write_text('TOK = "' + "ghp_" + "9kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI" + '"\n', encoding="utf-8")
            (root / "SECURITY.md").write_text("security@example.com\n", encoding="utf-8")
            (root / "escape.py").symlink_to(outside_secret)

            report = gate.scan_repository(root, fail_on="high")
            self.assertEqual(report.decision, "PASS")
            self.assertEqual(report.files_scanned, 1)
            self.assertGreaterEqual(report.files_skipped, 1)


class TestCLISarifEvidenceAndTamperDetection(unittest.TestCase):
    def test_cli_end_to_end_outputs_and_tamper_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "SECURITY.md").write_text("Contact: security@liebreich.dev\n", encoding="utf-8")
            (repo / "main.py").write_text("print('ok')\n", encoding="utf-8")

            sarif_out = root / "out" / "report.sarif.json"
            summary_out = root / "out" / "summary.md"
            evidence_out = root / "out" / "evidence.json"
            gh_summary = root / "gh_summary.md"
            gh_output = root / "gh_output.txt"

            env = os.environ.copy()
            env["GITHUB_STEP_SUMMARY"] = str(gh_summary)
            env["GITHUB_OUTPUT"] = str(gh_output)
            env["LIEBREICH_TEST_SEED"] = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SRC_DIR / "liebreich_gate.py"),
                    "--path",
                    str(repo),
                    "--sarif-out",
                    str(sarif_out),
                    "--summary-out",
                    str(summary_out),
                    "--evidence-out",
                    str(evidence_out),
                    "--fail-on",
                    "high",
                    "--signing-key-env",
                    "LIEBREICH_TEST_SEED",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(sarif_doc["$schema"], gate.SARIF_SCHEMA)
            self.assertEqual(sarif_doc["runs"][0]["properties"]["zero_egress"], True)

            self.assertIn("Liebreich Zero-Egress Security & EU Compliance Gate", summary_out.read_text(encoding="utf-8"))
            self.assertIn("gate-status=PASS", gh_output.read_text(encoding="utf-8"))
            self.assertTrue(gh_summary.exists())

            # Verify signed evidence via CLI
            verify_ok = subprocess.run(
                [sys.executable, str(SRC_DIR / "liebreich_gate.py"), "--verify-evidence", str(evidence_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify_ok.returncode, 0, verify_ok.stdout)
            self.assertIn("Valid Ed25519+SHA-256 receipt", verify_ok.stdout)

            # Tamper test: mutate decision in evidence JSON and verify rejection
            receipt = json.loads(evidence_out.read_text(encoding="utf-8"))
            receipt["payload"]["policy"]["decision"] = "TAMPERED"
            evidence_out.write_text(json.dumps(receipt), encoding="utf-8")
            verify_fail = subprocess.run(
                [sys.executable, str(SRC_DIR / "liebreich_gate.py"), "--verify-evidence", str(evidence_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(verify_fail.returncode, 0)
            self.assertIn("SHA-256 mismatch", verify_fail.stdout)


if __name__ == "__main__":
    unittest.main()
