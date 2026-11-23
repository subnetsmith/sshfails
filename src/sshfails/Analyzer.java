package sshfails;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Adds up failed logins per source address and spots bursts and logins that follow them. */
final class Analyzer {

    record Alert(LocalDateTime time, String ip, String user, String method, int failsBefore) {}

    static final class Source {
        final String ip;
        int fails;
        LocalDateTime first, last;
        final Map<String, Integer> users = new HashMap<>();
        final List<LogParser.Event> failEvents = new ArrayList<>();
        int peak;                 // most failures inside any one window
        LocalDateTime peakStart;

        Source(String ip) {
            this.ip = ip;
        }
    }

    // An attacker can try millions of distinct usernames; cap the maps so memory stays bounded.
    static final int MAX_KEYS = 10_000;
    static final String OTHER = "(other)";

    private final int threshold;
    private final Duration window;
    final Map<String, Source> sources = new HashMap<>();
    final Map<String, Integer> userTotals = new HashMap<>();
    final List<Alert> alerts = new ArrayList<>();
    int events;

    Analyzer(int threshold, Duration window) {
        this.threshold = threshold;
        this.window = window;
    }

    void add(LogParser.Event e) {
        events++;
        if (e.kind() == LogParser.Kind.FAILED) {
            Source s = sources.computeIfAbsent(e.ip(), Source::new);
            s.fails += e.count();
            if (s.first == null) s.first = e.time();
            s.last = e.time();
            s.failEvents.add(e);
            bump(s.users, e.user(), e.count());
            bump(userTotals, e.user(), e.count());
        } else {
            // A login from an address that has already failed many times may be a guessed password.
            Source s = sources.get(e.ip());
            if (s != null && s.fails >= threshold) {
                alerts.add(new Alert(e.time(), e.ip(), e.user(), e.method(), s.fails));
            }
        }
    }

    /** Works out each source's busiest window. Call once after the last add(). */
    void finish() {
        for (Source s : sources.values()) {
            List<LogParser.Event> f = s.failEvents;
            f.sort(Comparator.comparing(LogParser.Event::time));
            // Sliding window: grow on the right, drop from the left once wider than the window.
            int sum = 0, lo = 0;
            for (int hi = 0; hi < f.size(); hi++) {
                sum += f.get(hi).count();
                while (Duration.between(f.get(lo).time(), f.get(hi).time()).compareTo(window) > 0) {
                    sum -= f.get(lo).count();
                    lo++;
                }
                if (sum > s.peak) {
                    s.peak = sum;
                    s.peakStart = f.get(lo).time();
                }
            }
        }
    }

    boolean isBurst(Source s) {
        return s.peak >= threshold;
    }

    List<Source> sortedSources() {
        List<Source> list = new ArrayList<>(sources.values());
        list.sort(Comparator.comparingInt((Source s) -> s.fails).reversed().thenComparing(s -> s.ip));
        return list;
    }

    private static void bump(Map<String, Integer> map, String key, int n) {
        if (!map.containsKey(key) && map.size() >= MAX_KEYS) key = OTHER;
        map.merge(key, n, Integer::sum);
    }
}
