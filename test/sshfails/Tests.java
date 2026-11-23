package sshfails;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;

/** Plain test runner, no JUnit. Run with: java -ea -cp build/test sshfails.Tests */
public final class Tests {

    private static int passed = 0;

    public static void main(String[] args) {
        parsesFailedLine();
        parsesInvalidUserIsoAndSshdSession();
        expandsRepeatedMessages();
        spoofedUsernameKeepsRealAddress();
        rejectsBadLines();
        yearRollsOverAtNewYear();
        flagsBurstAndLoginAfterFailures();
        slowFailuresAreNotABurst();
        cleanStripsControlCharacters();
        cliRejectsBadInput();
        cliReportsSampleLog();
        System.out.println("all " + passed + " tests passed");
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError("FAILED: " + what);
        passed++;
    }

    static void parsesFailedLine() {
        var e = new LogParser(2026).parse(
                "Nov  2 03:01:15 web01 sshd[4503]: Failed password for root from 203.0.113.50 port 40120 ssh2");
        check(e != null, "failed line parses");
        check(e.kind() == LogParser.Kind.FAILED, "kind is FAILED");
        check(e.user().equals("root") && !e.invalidUser(), "user root, valid");
        check(e.ip().equals("203.0.113.50"), "ip");
        check(e.method().equals("password"), "method");
        check(e.time().equals(LocalDateTime.of(2026, 11, 2, 3, 1, 15)), "time");
    }

    static void parsesInvalidUserIsoAndSshdSession() {
        var p = new LogParser(2026);
        var e = p.parse("2026-11-02T17:05:31.402113+00:00 web01 sshd[6120]: "
                + "Failed password for invalid user admin from 2001:db8::7 port 34800 ssh2");
        check(e != null && e.invalidUser() && e.user().equals("admin"), "invalid user in ISO line");
        check(e.ip().equals("2001:db8::7"), "IPv6 address");
        var s = p.parse("Nov  2 09:15:00 web01 sshd-session[5300]: Accepted publickey for alice "
                + "from 192.0.2.10 port 60100 ssh2: ED25519 SHA256:abc");
        check(s != null && s.kind() == LogParser.Kind.ACCEPTED && s.user().equals("alice"), "sshd-session accepted");
    }

    static void expandsRepeatedMessages() {
        var e = new LogParser(2026).parse("Nov  2 03:01:19 web01 sshd[4503]: message repeated 5 times: "
                + "[ Failed password for root from 203.0.113.50 port 40120 ssh2]");
        check(e != null && e.count() == 5, "repeated message counts 5");
    }

    static void spoofedUsernameKeepsRealAddress() {
        var e = new LogParser(2026).parse("Nov  2 03:01:19 web01 sshd[1]: Failed password for invalid user "
                + "x from 192.0.2.99 port 1 ssh2 from 203.0.113.9 port 4000 ssh2");
        check(e != null && e.ip().equals("203.0.113.9"), "takes the last (real) address");
        check(e.user().equals("x from 192.0.2.99 port 1 ssh2"), "fake part stays in the username");
    }

    static void rejectsBadLines() {
        var p = new LogParser(2026);
        check(p.parse("Nov  2 02:58:01 web01 CRON[4410]: session opened for user root") == null, "not sshd");
        check(p.parse("Nov  2 03:04:06 web01 sshd[1]: Connection closed by 203.0.113.50 port 1 [preauth]") == null,
                "sshd but not a login result");
        check(p.parse("Nov  2 03:00:00 web01 sshd[1]: Failed password for root from evil.example port 1 ssh2") == null,
                "hostname instead of IP");
        check(p.parse("Nov  2 03:00:00 web01 sshd[1]: Failed password for root from 999.1.1.1 port 1 ssh2") == null,
                "bad IPv4");
        check(p.parse("Feb 30 03:00:00 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2") == null,
                "impossible date");
        check(p.parse("2026-13-02T03:00:00+00:00 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
                == null, "bad ISO date");
        check(p.parse("Nov  2 03:00:00 web01 sshd[1]: Failed password for " + "a".repeat(9000)
                + " from 192.0.2.1 port 1 ssh2") == null, "overlong line");
        check(p.parse("") == null, "empty line");
    }

    static void yearRollsOverAtNewYear() {
        var p = new LogParser(2025);
        var dec = p.parse("Dec 31 23:59:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2");
        var jan = p.parse("Jan  1 00:01:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2");
        check(dec.time().getYear() == 2025 && jan.time().getYear() == 2026, "Dec -> Jan moves to next year");
    }

    static void flagsBurstAndLoginAfterFailures() {
        var p = new LogParser(2026);
        var an = new Analyzer(5, Duration.ofMinutes(10));
        for (int i = 0; i < 6; i++) {
            an.add(p.parse("Nov  2 03:0" + i + ":00 h sshd[1]: Failed password for deploy from 198.51.100.23 port 1 ssh2"));
        }
        an.add(p.parse("Nov  2 03:07:00 h sshd[1]: Accepted password for deploy from 198.51.100.23 port 2 ssh2"));
        an.finish();
        var s = an.sources.get("198.51.100.23");
        check(s.fails == 6 && s.peak == 6 && an.isBurst(s), "6 failures in 5 min is a burst");
        check(an.alerts.size() == 1 && an.alerts.get(0).failsBefore() == 6, "login after burst raises an alert");
    }

    static void slowFailuresAreNotABurst() {
        var p = new LogParser(2026);
        var an = new Analyzer(3, Duration.ofMinutes(10));
        for (int h = 1; h <= 5; h++) {
            an.add(p.parse("Nov  2 0" + h + ":00:00 h sshd[1]: Failed password for root from 192.0.2.5 port 1 ssh2"));
        }
        an.add(p.parse("Nov  2 08:00:00 h sshd[1]: Accepted publickey for root from 192.0.2.5 port 1 ssh2"));
        an.finish();
        var s = an.sources.get("192.0.2.5");
        check(s.fails == 5 && s.peak == 1 && !an.isBurst(s), "one an hour is not a burst");
        check(an.alerts.size() == 1, "still alerts: 5 total failures >= threshold 3");
    }

    static void cleanStripsControlCharacters() {
        check(Main.clean("ro\u001b[31mot", 32).equals("ro?[31mot"), "ESC replaced");
        check(Main.clean("a‮b", 32).equals("a?b"), "bidi override replaced");
        check(Main.clean("x".repeat(40), 32).equals("x".repeat(32) + "..."), "long value cut");
    }

    static void cliRejectsBadInput() {
        var sink = new PrintStream(new ByteArrayOutputStream());
        check(Main.run(new String[]{}, sink, sink) == Main.EXIT_USAGE, "no file");
        check(Main.run(new String[]{"--threshold", "0", "x"}, sink, sink) == Main.EXIT_USAGE, "threshold 0");
        check(Main.run(new String[]{"--window"}, sink, sink) == Main.EXIT_USAGE, "missing value");
        check(Main.run(new String[]{"--bogus", "x"}, sink, sink) == Main.EXIT_USAGE, "unknown option");
        check(Main.run(new String[]{"does-not-exist.log"}, sink, sink) == Main.EXIT_USAGE, "missing file");
        check(Main.run(new String[]{"sample"}, sink, sink) == Main.EXIT_USAGE, "directory, not a file");
    }

    static void cliReportsSampleLog() {
        var buf = new ByteArrayOutputStream();
        var out = new PrintStream(buf, true, StandardCharsets.UTF_8);
        int code = Main.run(new String[]{"--year", "2026", "sample/auth.log"}, out, out);
        String text = buf.toString(StandardCharsets.UTF_8);
        check(code == Main.EXIT_LOGIN_AFTER_FAILS, "sample exits 2");
        check(text.contains("198.51.100.23    password login as 'deploy' after 12 failed attempts"), "deploy alert");
        check(!text.contains("login as 'alice'"), "one typo before a key login is not an alert");
        check(text.contains("203.0.113.50"), "burst source listed");
    }
}
