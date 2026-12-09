# sshfails

[![tests](https://github.com/subnetsmith/sshfails/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/sshfails/actions/workflows/ci.yml)

Reads an SSH server's auth log and tells you who tried to guess passwords, how fast, and whether any of them then got in.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: java -jar sshfails.jar sample/auth.log, with its real output on the included sample" src="docs/demo-light.svg">
</picture>

## Install

```
curl -LO https://github.com/subnetsmith/sshfails/releases/latest/download/sshfails.jar
```

Run it with `java -jar sshfails.jar` (Java 17 or newer). No other dependencies.

## Use

Read a log. The sample is in `sample/auth.log` and uses made-up addresses.

```
$ java -jar sshfails.jar auth.log
Read 24 lines, 19 sshd login events (burst = 5 failures in 10 min)

LOGIN AFTER FAILURES (check these first)
  2026-11-02 03:14:07  198.51.100.23    password login as 'deploy' after 12 failed attempts

FAILED LOGINS BY SOURCE
  SOURCE           FAILS  USERS  FIRST                LAST                 PEAK
  198.51.100.23       12      1  2026-11-02 03:10:20  2026-11-02 03:13:48  12 in 10 min  BURST
  203.0.113.50        12      5  2026-11-02 03:01:12  2026-11-02 03:09:55  12 in 10 min  BURST
  203.0.113.77         3      1  2026-11-02 09:15:00  2026-11-02 17:05:31  1 in 10 min
  192.0.2.10           1      1  2026-11-02 08:30:12  2026-11-02 08:30:12  1 in 10 min

TOP USERNAMES TRIED
  'deploy' 12, 'root' 10, 'admin' 2, 'alice' 1, 'oracle' 1, 'test' 1, 'ubuntu' 1
```

Exit code 2: an address failed 12 times and then logged in. That is the line to look at first.

Read from a pipe with `-`:

```
$ grep 203.0.113.50 auth.log | java -jar sshfails.jar -
Read 10 lines, 8 sshd login events (burst = 5 failures in 10 min)

FAILED LOGINS BY SOURCE
  SOURCE           FAILS  USERS  FIRST                LAST                 PEAK
  203.0.113.50        12      5  2026-11-02 03:01:12  2026-11-02 03:09:55  12 in 10 min  BURST

TOP USERNAMES TRIED
  'root' 7, 'admin' 2, 'oracle' 1, 'test' 1, 'ubuntu' 1
```

Exit code 1: a burst, but nobody got in.

Rotated `.gz` logs work too, and you can raise the bar:

```
$ java -jar sshfails.jar --threshold 20 auth.log.gz
Read 24 lines, 19 sshd login events (burst = 20 failures in 10 min)

FAILED LOGINS BY SOURCE
  SOURCE           FAILS  USERS  FIRST                LAST                 PEAK
  198.51.100.23       12      1  2026-11-02 03:10:20  2026-11-02 03:13:48  12 in 10 min
  203.0.113.50        12      5  2026-11-02 03:01:12  2026-11-02 03:09:55  12 in 10 min
  203.0.113.77         3      1  2026-11-02 09:15:00  2026-11-02 17:05:31  1 in 10 min
  192.0.2.10           1      1  2026-11-02 08:30:12  2026-11-02 08:30:12  1 in 10 min

TOP USERNAMES TRIED
  'deploy' 12, 'root' 10, 'admin' 2, 'alice' 1, 'oracle' 1, 'test' 1, 'ubuntu' 1
```

Options: `--threshold N` (default 5), `--window MIN` (default 10), `--year YYYY` (syslog lines have no year; default is this year). Pass several files oldest first, e.g. `auth.log.2.gz auth.log.1 auth.log`.

Exit codes: 0 nothing found, 1 a burst, 2 a login from an address that had failed `--threshold` times or more, 3 bad input. So it fits in a cron job or a check script.

## Why it's useful

fail2ban blocks addresses but does not tell you whether one got in before it was blocked. This answers that one question from the log you already have.
It also counts `message repeated N times` lines, which rsyslog uses to fold identical failures and which a plain `grep -c` undercounts.

## Limits

- Reads files only. It does not block anything, send packets or look up names.
- Counts `Failed ...` lines. A server that only allows keys logs few of those, so bursts there look smaller.
- Skips lines where sshd logged a hostname instead of an IP (`UseDNS yes`).
- ISO timestamps keep their local time and drop the offset, so don't mix logs from hosts in different time zones.
- Not a journald reader: use `journalctl -u ssh -o short | java -jar sshfails.jar -`.

## Build from source

```
sh build.sh
```

Compiles, runs the tests (`java -ea -cp build/test sshfails.Tests`) and writes `sshfails.jar`.

Only use on systems you own or have permission to monitor.
