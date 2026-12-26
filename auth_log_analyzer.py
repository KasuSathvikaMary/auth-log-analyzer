"""Authentication log parser and summary reporting CLI."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, TextIO

ISO_TIMESTAMP_RE = re.compile(
    r"^\s*(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
SYSLOG_TIMESTAMP_RE = re.compile(
    r"^\s*(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)

SSH_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\bAccepted\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
        ),
        "SUCCESS",
    ),
    (
        re.compile(
            r"\bFailed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
        ),
        "FAILED",
    ),
    (
        re.compile(r"\bInvalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"),
        "FAILED",
    ),
    (
        re.compile(
            r"\b(?:Connection\s+(?:closed|reset)|Disconnected\s+from)\s+"
            r"(?:authenticating|invalid)\s+user\s+(?P<user>\S+)\s+(?P<ip>\S+)"
        ),
        "FAILED",
    ),
]

KV_USER_RE = re.compile(r"\b(?:user|username|usr)=([^\s,|;]+)", re.IGNORECASE)
KV_IP_RE = re.compile(
    r"\b(?:ip|ip_address|src|source|rhost|client_ip|from)=([^\s,|;]+)",
    re.IGNORECASE,
)
KV_STATUS_RE = re.compile(
    r"\b(?:status|result|login|outcome|action|state)=([^\s,|;]+)",
    re.IGNORECASE,
)

SUCCESS_STATUSES = frozenset(
    {
        "success",
        "succeeded",
        "ok",
        "accepted",
        "pass",
        "passed",
        "allow",
        "allowed",
        "authenticated",
        "login_success",
    }
)
FAILED_STATUSES = frozenset(
    {
        "failed",
        "fail",
        "failure",
        "denied",
        "invalid",
        "rejected",
        "error",
        "unauthorized",
        "blocked",
        "login_failed",
    }
)


@dataclass(frozen=True)
class AuthEvent:
    """Represents a single parsed authentication event from a log line."""

    line_number: int
    timestamp: str
    username: str
    ip_address: str
    status: str


@dataclass(frozen=True)
class AuthSummary:
    """Aggregated summary statistics for parsed authentication events."""

    total_lines: int
    parsed_events: int
    skipped_lines: int
    success_count: int
    failed_count: int
    unique_users: int
    unique_ips: int
    first_timestamp: str | None
    last_timestamp: str | None
    user_stats: dict[str, dict[str, int]]
    ip_stats: dict[str, dict[str, int]]


def normalize_ip(token: str) -> str | None:
    """Validate and normalize an IPv4 or IPv6 token, stripping optional ports."""
    cleaned = token.strip().strip(",;")
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]

    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def normalize_status(raw_status: str) -> str | None:
    """Map raw status tokens to 'SUCCESS' or 'FAILED'."""
    token = raw_status.strip().strip(",;\"'").lower()
    if token in SUCCESS_STATUSES:
        return "SUCCESS"
    if token in FAILED_STATUSES:
        return "FAILED"
    return None


def extract_timestamp(line: str) -> tuple[str | None, str]:
    """Extract a leading ISO-8601 or syslog timestamp and return (timestamp, rest)."""
    for pattern in (ISO_TIMESTAMP_RE, SYSLOG_TIMESTAMP_RE):
        match = pattern.match(line)
        if match:
            ts = " ".join(match.group("ts").split())
            rest = line[match.end() :].strip()
            return ts, rest
    return None, line.strip()


def _parse_delimited_line(line: str, line_number: int) -> AuthEvent | None:
    """Parse pipe- or comma-delimited lines: timestamp, username, ip, status."""
    delimiter = "|" if "|" in line else ("," if line.count(",") >= 3 else None)
    if delimiter is None:
        return None

    parts = [part.strip() for part in line.split(delimiter)]
    if len(parts) < 4:
        return None

    ts, _ = extract_timestamp(parts[0])
    if ts is None:
        return None

    username = parts[1].strip("\"'")
    ip_addr = normalize_ip(parts[2])
    status = normalize_status(parts[3])
    if not username or ip_addr is None or status is None:
        return None

    return AuthEvent(
        line_number=line_number,
        timestamp=ts,
        username=username,
        ip_address=ip_addr,
        status=status,
    )


def parse_line(line: str, line_number: int = 1) -> AuthEvent | None:
    """Extract timestamp, username, IP address, and login status from a log line."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    delimited_event = _parse_delimited_line(stripped, line_number)
    if delimited_event is not None:
        return delimited_event

    timestamp, rest = extract_timestamp(stripped)
    if timestamp is None:
        return None

    for pattern, status in SSH_PATTERNS:
        match = pattern.search(rest)
        if match:
            ip_addr = normalize_ip(match.group("ip"))
            if ip_addr is not None:
                return AuthEvent(
                    line_number=line_number,
                    timestamp=timestamp,
                    username=match.group("user"),
                    ip_address=ip_addr,
                    status=status,
                )

    user_match = KV_USER_RE.search(rest)
    ip_match = KV_IP_RE.search(rest)
    status_match = KV_STATUS_RE.search(rest)

    if user_match and ip_match:
        ip_addr = normalize_ip(ip_match.group(1))
        if ip_addr is None:
            return None

        status: str | None = None
        if status_match:
            status = normalize_status(status_match.group(1))
        elif "authentication failure" in rest.lower():
            status = "FAILED"

        if status is not None:
            return AuthEvent(
                line_number=line_number,
                timestamp=timestamp,
                username=user_match.group(1).strip("\"'"),
                ip_address=ip_addr,
                status=status,
            )

    return None


def parse_lines(lines: Iterable[str]) -> tuple[list[AuthEvent], int]:
    """Parse an iterable of log lines into AuthEvent objects and total line count."""
    events: list[AuthEvent] = []
    total_lines = 0
    for line_number, line in enumerate(lines, start=1):
        total_lines = line_number
        event = parse_line(line, line_number=line_number)
        if event is not None:
            events.append(event)
    return events, total_lines


def summarize_events(events: list[AuthEvent], total_lines: int) -> AuthSummary:
    """Compute summary statistics from parsed authentication events."""
    status_counts = Counter(event.status for event in events)
    user_counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "SUCCESS": 0, "FAILED": 0}
    )
    ip_counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "SUCCESS": 0, "FAILED": 0}
    )

    for event in events:
        user_counts[event.username]["total"] += 1
        user_counts[event.username][event.status] += 1
        ip_counts[event.ip_address]["total"] += 1
        ip_counts[event.ip_address][event.status] += 1

    sorted_users = dict(
        sorted(
            user_counts.items(),
            key=lambda item: (-item[1]["total"], item[0]),
        )
    )
    sorted_ips = dict(
        sorted(
            ip_counts.items(),
            key=lambda item: (-item[1]["FAILED"], -item[1]["total"], item[0]),
        )
    )

    return AuthSummary(
        total_lines=total_lines,
        parsed_events=len(events),
        skipped_lines=total_lines - len(events),
        success_count=status_counts.get("SUCCESS", 0),
        failed_count=status_counts.get("FAILED", 0),
        unique_users=len(user_counts),
        unique_ips=len(ip_counts),
        first_timestamp=events[0].timestamp if events else None,
        last_timestamp=events[-1].timestamp if events else None,
        user_stats=sorted_users,
        ip_stats=sorted_ips,
    )


def format_report(
    events: list[AuthEvent],
    summary: AuthSummary,
    include_events: bool = True,
) -> str:
    """Format extracted authentication events and summary statistics for display."""
    sections: list[str] = []

    if include_events:
        if events:
            ts_width = max(len("Timestamp"), *(len(e.timestamp) for e in events))
            user_width = max(len("Username"), *(len(e.username) for e in events))
            ip_width = max(len("IP Address"), *(len(e.ip_address) for e in events))
            status_width = max(len("Status"), *(len(e.status) for e in events))

            header = (
                f"{'Timestamp':<{ts_width}}  "
                f"{'Username':<{user_width}}  "
                f"{'IP Address':<{ip_width}}  "
                f"{'Status':<{status_width}}"
            )
            divider = "-" * len(header)
            rows = [
                f"{e.timestamp:<{ts_width}}  "
                f"{e.username:<{user_width}}  "
                f"{e.ip_address:<{ip_width}}  "
                f"{e.status:<{status_width}}"
                for e in events
            ]
            sections.append(
                "\n".join(["Extracted Events", "================", header, divider, *rows])
            )
        else:
            sections.append("Extracted Events\n================\nNo matching authentication events found.")

    total_events = summary.parsed_events
    success_pct = (summary.success_count / total_events * 100) if total_events else 0.0
    failed_pct = (summary.failed_count / total_events * 100) if total_events else 0.0

    summary_lines = [
        "Authentication Log Summary",
        "==========================",
        f"Total lines read   : {summary.total_lines}",
        f"Parsed events      : {summary.parsed_events}",
        f"Skipped lines      : {summary.skipped_lines}",
        f"Successful logins  : {summary.success_count} ({success_pct:.1f}%)",
        f"Failed logins      : {summary.failed_count} ({failed_pct:.1f}%)",
        f"Unique usernames   : {summary.unique_users}",
        f"Unique IP addresses: {summary.unique_ips}",
    ]
    if summary.first_timestamp and summary.last_timestamp:
        summary_lines.append(
            f"Time window        : {summary.first_timestamp} -> {summary.last_timestamp}"
        )

    if summary.user_stats:
        summary_lines.append("")
        summary_lines.append("By Username:")
        for username, counts in summary.user_stats.items():
            summary_lines.append(
                f"  - {username}: {counts['total']} total "
                f"({counts['SUCCESS']} success, {counts['FAILED']} failed)"
            )

    if summary.ip_stats:
        summary_lines.append("")
        summary_lines.append("By IP Address:")
        for ip_addr, counts in summary.ip_stats.items():
            summary_lines.append(
                f"  - {ip_addr}: {counts['total']} total "
                f"({counts['SUCCESS']} success, {counts['FAILED']} failed)"
            )

    sections.append("\n".join(summary_lines))
    return "\n\n".join(sections)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="auth-log-analyzer",
        description=(
            "Read an authentication log, extract timestamp, username, IP address, "
            "and login status from each line, and print a summary."
        ),
    )
    parser.add_argument(
        "logfile",
        help="Path to the authentication log file, or '-' to read from standard input.",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Only print the summary report without listing individual extracted lines.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output extracted events and summary as JSON.",
    )
    return parser


def analyze_stream(stream: TextIO) -> tuple[list[AuthEvent], AuthSummary]:
    """Read lines from an open text stream and return events and summary."""
    events, total_lines = parse_lines(stream)
    summary = summarize_events(events, total_lines)
    return events, summary


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.logfile == "-":
        events, summary = analyze_stream(sys.stdin)
    else:
        log_path = Path(args.logfile)
        if not log_path.is_file():
            print(f"Error: log file not found: {log_path}", file=sys.stderr)
            return 1
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            events, summary = analyze_stream(handle)

    if args.json_output:
        payload = {
            "summary": asdict(summary),
            "events": [] if args.summary_only else [asdict(e) for e in events],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_report(events, summary, include_events=not args.summary_only))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
