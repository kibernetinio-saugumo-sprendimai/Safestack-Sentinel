import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from sentinel.checks import CommandResult, firewall_check, listening_ports, query, ssh_check, update_check
from sentinel.cli import main
from sentinel.plugins import discover
from sentinel.profiles import load, PROFILES
from sentinel.notify import telegram
from sentinel.report import build
from sentinel.model import Finding


class ObservationRegressions(unittest.TestCase):
    def listeners(self, result, system="Linux", command="/usr/bin/ss"):
        with patch("sentinel.checks.platform.system", return_value=system), \
             patch("sentinel.checks.trusted_command", return_value=command), \
             patch("sentinel.checks.query", return_value=result):
            return listening_ports()

    def test_missing_failed_and_unparseable_listener_queries_are_unknown(self):
        cases = [CommandResult(stderr="timeout"), CommandResult("garbage", "", 0),
                 CommandResult("", "permission denied", 1), CommandResult("", "", 0)]
        for result in cases:
            with self.subTest(result=result):
                self.assertEqual(self.listeners(result).status, "unknown")
        self.assertEqual(self.listeners(CommandResult(), command=None).status, "unknown")
        self.assertEqual(self.listeners(CommandResult(), system="Windows").status, "unknown")

    def test_header_only_ss_and_actual_listener(self):
        header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        self.assertEqual(self.listeners(CommandResult(header, "", 0)).status, "pass")
        finding = self.listeners(CommandResult(header + "tcp LISTEN 0 10 0.0.0.0:22 0.0.0.0:*\n", "", 0))
        self.assertEqual(finding.status, "review")
        self.assertIn("1 TCP/UDP", finding.summary)

    def test_mac_listener_no_match_exit_is_not_assumed_safe(self):
        self.assertEqual(self.listeners(CommandResult("", "", 1), system="Darwin").status, "unknown")

    def test_failed_command_does_not_hide_return_code(self):
        with patch("sentinel.checks.subprocess.run", return_value=Mock(stdout="0 upgraded", stderr="error", returncode=1)):
            self.assertFalse(query(["/usr/bin/apt-get", "-s", "upgrade"]).ok)
        with patch("sentinel.checks.subprocess.run", side_effect=subprocess.TimeoutExpired("ss", 5)):
            self.assertFalse(query(["/usr/bin/ss"]).ok)

    def test_firewall_errors_are_unknown_even_when_output_contains_active(self):
        with patch("sentinel.checks.platform.system", return_value="Linux"), \
             patch("sentinel.checks.trusted_command", return_value="/usr/sbin/ufw"), \
             patch("sentinel.checks.query", return_value=CommandResult("Status: active", "error", 1)):
            self.assertEqual(firewall_check().status, "unknown")

    def test_apt_failed_result_with_zero_upgrades_is_unknown(self):
        with patch("sentinel.checks.platform.system", return_value="Linux"), \
             patch("sentinel.checks.trusted_command", return_value="/usr/bin/apt-get"), \
             patch("sentinel.checks.query", return_value=CommandResult("0 upgraded", "error", 1)):
            self.assertEqual(update_check().status, "unknown")

    def test_effective_ssh_defaults_not_regex_match_blocks(self):
        with patch("sentinel.checks.trusted_command", return_value="/usr/sbin/sshd"), \
             patch("sentinel.checks.query", return_value=CommandResult("permitrootlogin yes\npasswordauthentication yes\n", "", 0)) as call:
            self.assertEqual(ssh_check().status, "fail")
            call.assert_called_once_with(["/usr/sbin/sshd", "-T"])

    def test_secure_ssh_defaults_still_require_match_review(self):
        with patch("sentinel.checks.trusted_command", return_value="/usr/sbin/sshd"), \
             patch("sentinel.checks.query", return_value=CommandResult("permitrootlogin no\npasswordauthentication no\n", "", 0)):
            self.assertEqual(ssh_check().status, "review")

    def test_unavailable_ssh_is_unknown(self):
        with patch("sentinel.checks.trusted_command", return_value=None):
            self.assertEqual(ssh_check().status, "unknown")

    def test_failed_plugins_are_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "broken.py").write_text('def run():\n    raise RuntimeError("hidden failure")\n')
            findings = discover(tmp)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].status, "unknown")
            self.assertEqual(findings[0].evidence, "RuntimeError")

    def test_profiles_and_plan_work_without_external_data_files(self):
        for name in PROFILES:
            self.assertEqual(load(name)["name"], name)
        with self.assertRaises(ValueError):
            load("../../etc/passwd")
        with tempfile.TemporaryDirectory() as tmp, patch("sentinel.cli.run_all", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
            output = Path(tmp) / "plan.json"
            self.assertEqual(main(["plan", "--profile", "raspberry-pi-vpn", "--json", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text())["profile"]["name"], "raspberry-pi-vpn")

    def test_telegram_invalid_token_cannot_change_request_path(self):
        with patch.dict("os.environ", {"SENTINEL_TELEGRAM_BOT_TOKEN": "1:a?redirect=bad", "SENTINEL_TELEGRAM_CHAT_ID": "123"}), \
             patch("sentinel.notify.HTTPSConnection") as connection:
            with self.assertRaises(ValueError):
                telegram({"score": 100, "generated_at": "now"})
            connection.assert_not_called()

    def test_telegram_uses_fixed_tls_host_without_following_redirects(self):
        with patch.dict("os.environ", {"SENTINEL_TELEGRAM_BOT_TOKEN": "1:abc", "SENTINEL_TELEGRAM_CHAT_ID": "123"}), \
             patch("sentinel.notify.HTTPSConnection") as connection:
            connection.return_value.getresponse.return_value.status = 302
            self.assertFalse(telegram({"score": 100, "generated_at": "now"}))
            connection.assert_called_once_with("api.telegram.org", timeout=8.0)
            connection.return_value.close.assert_called_once()

    def test_unknown_findings_and_empty_audits_cannot_claim_overall_pass(self):
        for findings in ([], [Finding("missing", "high", "unknown", "Cannot inspect")]):
            report = build(findings)
            self.assertEqual(report["assessment"], "review")
        self.assertEqual(build([Finding("bad", "high", "fail", "Failed")])["assessment"], "fail")


class HardeningRegressions(unittest.TestCase):
    def test_report_unexpected_status_cannot_claim_pass_and_html_escapes_header(self):
        from sentinel.report import write_html
        report = build([Finding("custom", "low", "unexpected", "odd")])
        self.assertEqual(report["assessment"], "review")
        report["assessment"] = "<script>"
        report["score"] = "<b>100</b>"
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.html"
            write_html(report, str(output))
            content = output.read_text(encoding="utf-8")
            self.assertNotIn("<script>", content)
            self.assertNotIn("<b>100</b>", content)

    def test_plugins_reject_invalid_finding_status_and_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bad_status.py").write_text(
                'from sentinel.model import Finding\n'
                'def run():\n'
                '    return Finding("x", "low", "bogus", "bad status")\n',
                encoding="utf-8",
            )
            (Path(tmp) / "bad_sev.py").write_text(
                'from sentinel.model import Finding\n'
                'def run():\n'
                '    return Finding("y", "extreme", "pass", "bad severity")\n',
                encoding="utf-8",
            )
            findings = discover(tmp)
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.status == "unknown" and f.summary == "Invalid plugin result" for f in findings))

    def test_history_ignores_non_dict_rows_and_rejects_symlinks(self):
        from sentinel.history import load as load_history
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            history = root / "history.jsonl"
            history.write_text('{"score": 90}\n123\n"str"\n[]\nnot-json\n{"score": 95}\n\n', encoding="utf-8")
            self.assertEqual(load_history(str(history), limit=2), [{"score": 90}, {"score": 95}])
            link = root / "link.jsonl"
            try:
                link.symlink_to(history)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported")
            with self.assertRaises(ValueError):
                load_history(str(link))

    def test_sign_refuses_to_overwrite_input_or_private_key(self):
        from sentinel.signing import generate, sign
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report.json"
            private = root / "private.pem"
            public = root / "public.pem"
            report.write_text('{"ok": true}\n', encoding="utf-8")
            generate(str(private), str(public))
            original_key = private.read_bytes()
            with self.assertRaises(ValueError):
                sign(str(report), str(report), str(private))
            with self.assertRaises(ValueError):
                sign(str(report), str(private), str(private))
            self.assertEqual(report.read_text(encoding="utf-8"), '{"ok": true}\n')
            self.assertEqual(private.read_bytes(), original_key)
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                self.assertEqual(main(["sign", str(report), str(private), str(private)]), 2)
            self.assertIn("Signing failed:", error.getvalue())

    def test_dashboard_blocks_dotfiles_and_private_keys_and_validates_port(self):
        from sentinel.dashboard import _is_safe_dashboard_path, serve
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for forbidden in (".env", ".git/config", "private.pem", "tls.KEY", "sub/.secret"):
                self.assertFalse(_is_safe_dashboard_path(root, root / forbidden), forbidden)
            self.assertTrue(_is_safe_dashboard_path(root, root / "report.html"))
            with self.assertRaises(ValueError):
                serve(str(root), port=70000)

    def test_pdf_sanitizes_control_chars_and_paginates_long_reports(self):
        from sentinel.pdf import write_pdf
        findings = [Finding(f"chk{i}", "low", "pass", f"line {i}\n) Tj (INJECT") for i in range(60)]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "long.pdf"
            write_pdf(build(findings), str(output))
            data = output.read_bytes()
            self.assertNotIn(b"\n) Tj (INJECT", data)
            self.assertIn(b"/Count 2 >>", data)
            xref = int(data.split(b"startxref\n")[1].splitlines()[0])
            self.assertTrue(data[xref:].startswith(b"xref\n"))
            rows = data[xref:].splitlines()[3:10]
            for number, row in enumerate(rows, 1):
                offset = int(row.split()[0])
                self.assertTrue(data[offset:].startswith(f"{number} 0 obj\n".encode()))

    def test_run_all_accepts_generator(self):
        from sentinel.checks import run_all
        selected = Mock(return_value=Finding("platform", "info", "pass", "ok"))
        with patch.dict("sentinel.checks.CHECKS", {"platform": selected}, clear=True):
            result = run_all(name for name in ["platform"])
            self.assertEqual(len(result), 1)
            selected.assert_called_once_with()

    def test_cli_telegram_distinguishes_missing_creds_from_failure(self):
        with patch("sentinel.cli.run_all", return_value=[]):
            out = io.StringIO()
            with patch.dict("os.environ", {}, clear=True), contextlib.redirect_stdout(out):
                self.assertEqual(main(["audit", "--telegram"]), 0)
            self.assertIn("credentials missing", out.getvalue())

            err = io.StringIO()
            with patch.dict("os.environ", {"SENTINEL_TELEGRAM_BOT_TOKEN": "1:abc", "SENTINEL_TELEGRAM_CHAT_ID": "123"}), \
                 patch("sentinel.cli.telegram", return_value=False), \
                 contextlib.redirect_stderr(err):
                self.assertEqual(main(["audit", "--telegram"]), 2)
            self.assertIn("Telegram notification failed", err.getvalue())

    def test_safeio_allows_system_tmp_and_integrity_enforces_size_limit(self):
        from sentinel.integrity import digest
        from sentinel.safeio import atomic_write
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(b"0123456789")
            with self.assertRaises(ValueError):
                digest(str(sample), max_bytes=5)
        tmp_path = Path("/tmp/safestack-sentinel-selftest.tmp")
        try:
            atomic_write(str(tmp_path), b"ok\n")
            self.assertEqual(tmp_path.read_bytes(), b"ok\n")
        finally:
            try:
                tmp_path.unlink()
            except OSError:
                pass

    def test_plugins_refuse_world_writable_file_and_directory(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = root / "unsafe.py"
            plugin.write_text('raise AssertionError("world-writable plugin must not execute")\n', encoding="utf-8")
            os.chmod(plugin, 0o666)
            findings = discover(str(root))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].status, "unknown")
            self.assertIn("world-writable", findings[0].summary)

            os.chmod(plugin, 0o600)
            os.chmod(root, 0o777)
            try:
                dir_findings = discover(str(root))
            finally:
                os.chmod(root, 0o700)
            self.assertEqual(len(dir_findings), 1)
            self.assertEqual(dir_findings[0].status, "unknown")
            self.assertIn("world-writable", dir_findings[0].summary)
