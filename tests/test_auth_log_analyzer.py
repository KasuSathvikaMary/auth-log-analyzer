"""Unit tests for auth_log_analyzer."""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from auth_log_analyzer import (
    AuthEvent,
    analyze_stream,
    main,
    parse_line,
    parse_lines,
    summarize_events,
)


class TestAuthLogAnalyzer(unittest.TestCase):
    def test_parse_openssh_accepted_and_failed(self) -> None:
        accepted = parse_line(
            "Dec 26 08:12:04 host sshd[101]: Accepted publickey for alice from 192.168.1.15 port 54120 ssh2",
            line_number=1,
        )
        self.assertEqual(
            accepted,
            AuthEvent(1, "Dec 26 08:12:04", "alice", "192.168.1.15", "SUCCESS"),
        )

        failed = parse_line(
            "Dec  6 08:14:32 host sshd[102]: Failed password for invalid user admin from 203.0.113.45 port 49812 ssh2",
            line_number=2,
        )
        self.assertEqual(
            failed,
            AuthEvent(2, "Dec 6 08:14:32", "admin", "203.0.113.45", "FAILED"),
        )

    def test_parse_key_value_and_pam(self) -> None:
        kv = parse_line(
            "2026-12-26T08:20:00Z auth-api username=charlie src=10.0.0.5:443 outcome=denied",
            line_number=3,
        )
        self.assertEqual(
            kv,
            AuthEvent(3, "2026-12-26T08:20:00Z", "charlie", "10.0.0.5", "FAILED"),
        )

        pam = parse_line(
            "Dec 26 09:00:01 host sshd[999]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root",
            line_number=4,
        )
        self.assertEqual(
            pam,
            AuthEvent(4, "Dec 26 09:00:01", "root", "198.51.100.7", "FAILED"),
        )

    def test_parse_delimited_and_ipv6(self) -> None:
        pipe_line = parse_line("2026-12-26 08:25:41 | bob | 10.0.0.8 | OK", line_number=5)
        self.assertEqual(
            pipe_line,
            AuthEvent(5, "2026-12-26 08:25:41", "bob", "10.0.0.8", "SUCCESS"),
        )

        csv_ipv6 = parse_line(
            "2026-12-26T08:30:05+05:30,dave,[2001:db8::10]:2222,FAILED",
            line_number=6,
        )
        self.assertEqual(
            csv_ipv6,
            AuthEvent(6, "2026-12-26T08:30:05+05:30", "dave", "2001:db8::10", "FAILED"),
        )

    def test_skips_unrelated_and_blank_lines(self) -> None:
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("# comment"))
        self.assertIsNone(
            parse_line("Dec 26 08:35:00 host systemd-logind[512]: New session 42 of user alice.")
        )

    def test_summarize_events(self) -> None:
        lines = [
            "2026-12-26T08:00:00Z user=alice ip=192.168.1.10 status=SUCCESS\n",
            "2026-12-26T08:01:00Z user=alice ip=192.168.1.10 status=FAILED\n",
            "2026-12-26T08:02:00Z user=bob ip=10.0.0.2 status=FAILED\n",
            "ignored line\n",
        ]
        events, total_lines = parse_lines(lines)
        summary = summarize_events(events, total_lines)

        self.assertEqual(summary.total_lines, 4)
        self.assertEqual(summary.parsed_events, 3)
        self.assertEqual(summary.skipped_lines, 1)
        self.assertEqual(summary.success_count, 1)
        self.assertEqual(summary.failed_count, 2)
        self.assertEqual(summary.unique_users, 2)
        self.assertEqual(summary.unique_ips, 2)
        self.assertEqual(summary.first_timestamp, "2026-12-26T08:00:00Z")
        self.assertEqual(summary.last_timestamp, "2026-12-26T08:02:00Z")
        self.assertEqual(summary.user_stats["alice"], {"total": 2, "SUCCESS": 1, "FAILED": 1})

    def test_cli_json_on_sample_log(self) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "sample_auth.log"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main([str(sample_path), "--json"])
        self.assertEqual(exit_code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data["summary"]["total_lines"], 10)
        self.assertEqual(data["summary"]["parsed_events"], 9)
        self.assertEqual(data["summary"]["skipped_lines"], 1)
        self.assertEqual(data["summary"]["success_count"], 4)
        self.assertEqual(data["summary"]["failed_count"], 5)

    def test_cli_missing_file_returns_nonzero(self) -> None:
        exit_code = main(["/nonexistent/path/auth.log"])
        self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()
