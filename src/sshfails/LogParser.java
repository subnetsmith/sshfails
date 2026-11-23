package sshfails;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Turns one auth.log line into an Event, or null when it is not an sshd login line. */
final class LogParser {

    enum Kind { FAILED, ACCEPTED }

    record Event(LocalDateTime time, Kind kind, String method, String user,
                 boolean invalidUser, String ip, int count) {}

    // Lines longer than this are skipped: real sshd lines are short, and it bounds regex work.
    static final int MAX_LINE = 8192;

    private static final List<String> MONTHS = List.of(
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec");

    // Classic syslog: "Nov  3 03:14:07 host sshd[812]: msg". OpenSSH 9.8+ logs as "sshd-session".
    private static final Pattern SYSLOG = Pattern.compile(
            "^([A-Z][a-z]{2}) +(\\d{1,2}) (\\d{2}):(\\d{2}):(\\d{2}) \\S+ sshd(?:-session)?\\[\\d+\\]: (.*)$");
    // rsyslog high-precision format: "2026-11-03T03:14:07.123456+00:00 host sshd[812]: msg"
    private static final Pattern ISO = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T\\S+) \\S+ sshd(?:-session)?\\[\\d+\\]: (.*)$");
    // rsyslog folds identical lines into one: "message repeated 5 times: [ Failed password ... ]"
    private static final Pattern REPEATED = Pattern.compile(
            "^message repeated (\\d{1,6}) times: \\[ ?(.*?) ?\\]$");
    // The user part is greedy on purpose. The username is chosen by the attacker and may contain
    // " from 1.2.3.4 port 1", but sshd always writes the real address last, so we take the last one.
    private static final Pattern FAILED = Pattern.compile(
            "^Failed (\\S+) for (invalid user )?(.*) from (\\S+) port \\d+(?: ssh2)?(?:: .*)?$");
    private static final Pattern ACCEPTED = Pattern.compile(
            "^Accepted (\\S+) for (.*) from (\\S+) port \\d+(?: ssh2)?(?:: .*)?$");

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");

    // Syslog lines carry no year, so we track it ourselves.
    private int year;
    private int lastMonth = 0;

    LogParser(int startYear) {
        this.year = startYear;
    }

    Event parse(String line) {
        if (line.length() > MAX_LINE) return null;

        LocalDateTime time;
        String msg;
        Matcher m = SYSLOG.matcher(line);
        if (m.matches()) {
            time = syslogTime(m);
            msg = m.group(6);
        } else {
            m = ISO.matcher(line);
            if (!m.matches()) return null;
            time = isoTime(m.group(1));
            msg = m.group(2);
        }
        if (time == null) return null;

        int count = 1;
        Matcher r = REPEATED.matcher(msg);
        if (r.matches()) {
            count = Integer.parseInt(r.group(1));
            msg = r.group(2);
        }

        Matcher f = FAILED.matcher(msg);
        if (f.matches() && isIp(f.group(4))) {
            return new Event(time, Kind.FAILED, f.group(1), f.group(3), f.group(2) != null, f.group(4), count);
        }
        Matcher a = ACCEPTED.matcher(msg);
        if (a.matches() && isIp(a.group(3))) {
            return new Event(time, Kind.ACCEPTED, a.group(1), a.group(2), false, a.group(3), count);
        }
        return null;
    }

    private LocalDateTime syslogTime(Matcher m) {
        int month = MONTHS.indexOf(m.group(1)) + 1;
        if (month == 0) return null;
        // A big jump backwards (Dec -> Jan) means the log crossed New Year.
        // A small one is just files passed out of order, so leave the year alone.
        if (lastMonth - month >= 6) year++;
        lastMonth = month;
        try {
            return LocalDateTime.of(year, month, Integer.parseInt(m.group(2)),
                    Integer.parseInt(m.group(3)), Integer.parseInt(m.group(4)), Integer.parseInt(m.group(5)));
        } catch (DateTimeException e) {
            return null; // e.g. "Feb 30" or hour 25
        }
    }

    private static LocalDateTime isoTime(String s) {
        try {
            // shortcut: keeps the wall-clock time and drops the offset; fine for one host's log,
            // upgrade to Instant if you merge logs from hosts in different time zones.
            return OffsetDateTime.parse(s).toLocalDateTime();
        } catch (DateTimeException e) {
            return null;
        }
    }

    /** Only accept IP literals. Never resolve names: that would send DNS queries for attacker text. */
    static boolean isIp(String s) {
        return IPV4.matcher(s).matches() || (s.indexOf(':') >= 0 && IPV6.matcher(s).matches());
    }
}
