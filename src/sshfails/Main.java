package sshfails;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Year;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/** Command line: read auth.log files, print a report, exit 0 (quiet), 1 (a burst) or 2 (login after failures). */
public final class Main {

    static final int EXIT_OK = 0, EXIT_BURST = 1, EXIT_LOGIN_AFTER_FAILS = 2, EXIT_USAGE = 3;

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final String USAGE = """
            usage: sshfails [--threshold N] [--window MIN] [--year YYYY] FILE...
              FILE         auth.log, secure, a rotated .gz, or - for stdin (oldest first)
              --threshold  failures from one address that count as a burst (default 5)
              --window     burst window in minutes (default 10)
              --year       year of the first syslog line, which has no year (default this year)
            exit: 0 nothing found, 1 a burst, 2 a login from an address that had failed
                  --threshold times or more, 3 bad input""";

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        int threshold = 5, windowMin = 10, year = Year.now().getValue();
        List<String> files = new ArrayList<>();
        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "-h", "--help" -> { out.println(USAGE); return EXIT_OK; }
                    case "--threshold" -> threshold = intArg(args, ++i, 1, 1_000_000);
                    case "--window" -> windowMin = intArg(args, ++i, 1, 1440);
                    case "--year" -> year = intArg(args, ++i, 1970, 2200);
                    default -> {
                        if (args[i].startsWith("--")) throw new IllegalArgumentException("unknown option " + args[i]);
                        files.add(args[i]);
                    }
                }
            }
            if (files.isEmpty()) throw new IllegalArgumentException("no input file given");
        } catch (IllegalArgumentException e) {
            err.println("sshfails: " + e.getMessage());
            err.println(USAGE);
            return EXIT_USAGE;
        }

        LogParser parser = new LogParser(year);
        Analyzer an = new Analyzer(threshold, Duration.ofMinutes(windowMin));
        long lines = 0;
        for (String f : files) {
            try (BufferedReader r = open(f)) {
                String line;
                while ((line = r.readLine()) != null) {
                    lines++;
                    LogParser.Event e = parser.parse(line);
                    if (e != null) an.add(e);
                }
            } catch (IOException | InvalidPathException e) {
                err.println("sshfails: cannot read " + clean(f, 200) + ": " + e.getMessage());
                return EXIT_USAGE;
            }
        }
        an.finish();
        report(out, an, lines, threshold, windowMin);

        if (!an.alerts.isEmpty()) return EXIT_LOGIN_AFTER_FAILS;
        return an.sources.values().stream().anyMatch(an::isBurst) ? EXIT_BURST : EXIT_OK;
    }

    private static int intArg(String[] args, int i, int min, int max) {
        if (i >= args.length) throw new IllegalArgumentException(args[i - 1] + " needs a number");
        try {
            int v = Integer.parseInt(args[i]);
            if (v < min || v > max) throw new NumberFormatException();
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(args[i - 1] + " must be a whole number from " + min + " to " + max);
        }
    }

    private static BufferedReader open(String name) throws IOException {
        InputStream in;
        if (name.equals("-")) {
            in = System.in;
        } else {
            Path p = Path.of(name);
            if (!Files.isRegularFile(p)) throw new IOException("not a regular file");
            in = Files.newInputStream(p);
            if (name.endsWith(".gz")) in = new GZIPInputStream(in);
        }
        // Usernames in the log are attacker-typed bytes. Replace invalid UTF-8 instead of crashing on it.
        CharsetDecoder d = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        return new BufferedReader(new InputStreamReader(in, d));
    }

    private static void report(PrintStream out, Analyzer an, long lines, int threshold, int windowMin) {
        out.printf("Read %d lines, %d sshd login events (burst = %d failures in %d min)%n",
                lines, an.events, threshold, windowMin);

        if (!an.alerts.isEmpty()) {
            out.println();
            out.println("LOGIN AFTER FAILURES (check these first)");
            for (Analyzer.Alert a : an.alerts) {
                out.printf("  %s  %-15s  %s login as '%s' after %d failed attempts%n",
                        a.time().format(TS), a.ip(), clean(a.method(), 20), clean(a.user(), 32), a.failsBefore());
            }
        }

        out.println();
        if (an.sources.isEmpty()) {
            out.println("No failed logins found.");
            return;
        }
        out.println("FAILED LOGINS BY SOURCE");
        out.printf("  %-15s %6s %6s  %-19s  %-19s  %s%n", "SOURCE", "FAILS", "USERS", "FIRST", "LAST", "PEAK");
        for (Analyzer.Source s : an.sortedSources()) {
            String peak = s.peak + " in " + windowMin + " min" + (an.isBurst(s) ? "  BURST" : "");
            out.printf("  %-15s %6d %6d  %s  %s  %s%n",
                    s.ip, s.fails, s.users.size(), s.first.format(TS), s.last.format(TS), peak);
        }

        out.println();
        out.println("TOP USERNAMES TRIED");
        List<String> top = an.userTotals.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .limit(8)
                .map(e -> "'" + clean(e.getKey(), 32) + "' " + e.getValue())
                .toList();
        out.println("  " + String.join(", ", top));
    }

    /**
     * Make attacker-controlled text safe to print: control characters (including the ESC that
     * starts terminal escape sequences) become '?', and long values are cut short.
     */
    static String clean(String s, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && b.length() < max; i++) {
            char c = s.charAt(i);
            boolean control = c < 0x20 || (c >= 0x7f && c <= 0x9f) || (c >= 0x202a && c <= 0x202e)
                    || (c >= 0x2066 && c <= 0x2069);
            b.append(control ? '?' : c);
        }
        if (s.length() > max) b.append("...");
        return b.toString();
    }
}
