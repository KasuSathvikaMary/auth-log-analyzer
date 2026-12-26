# Auth Log Analyzer

A lightweight, zero-dependency Python CLI tool that reads an authentication log, extracts the **timestamp**, **username**, **IP address**, and **login status** from each line, and prints a summary report.

## Features

- Extracts `timestamp`, `username`, `ip_address` (IPv4 & IPv6), and normalized `status` (`SUCCESS` / `FAILED`)
- Supports multiple common log formats:
  - **OpenSSH / Syslog** (`Accepted password/publickey ...`, `Failed password ...`, `Invalid user ...`, `pam_unix` authentication failures)
  - **Key-value logs** (`2026-12-26T08:20:00Z auth-api user=alice ip=192.168.1.15 status=SUCCESS`)
  - **Pipe- or comma-delimited logs** (`timestamp | username | ip | status`)
- Prints both the extracted per-line table and an aggregated summary (counts, percentages, unique users/IPs, per-user and per-IP breakdowns, and time window)
- Supports `--summary-only`, `--json`, and reading from standard input (`-`)

## Usage

```bash
python3 auth_log_analyzer.py sample_auth.log
```

Print only the summary:

```bash
python3 auth_log_analyzer.py sample_auth.log --summary-only
```

Output JSON:

```bash
python3 auth_log_analyzer.py sample_auth.log --json
```

Read from stdin:

```bash
cat sample_auth.log | python3 auth_log_analyzer.py -
```

## Example Output

```text
Extracted Events
================
Timestamp                  Username  IP Address     Status
-----------------------------------------------------------
Dec 26 08:12:04            alice     192.168.1.15   SUCCESS
Dec 26 08:14:32            admin     203.0.113.45   FAILED
...

Authentication Log Summary
==========================
Total lines read   : 10
Parsed events      : 9
Skipped lines      : 1
Successful logins  : 4 (44.4%)
Failed logins      : 5 (55.6%)
Unique usernames   : 6
Unique IP addresses: 5
Time window        : Dec 26 08:12:04 -> 2026-12-26T08:30:05+05:30
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
