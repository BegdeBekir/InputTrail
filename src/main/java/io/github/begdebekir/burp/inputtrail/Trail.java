package io.github.begdebekir.burp.inputtrail;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The tracked inputs (seeds) and the sinks found for each. Strings only, bounded, thread-safe, serialisable to JSON
 * for the Burp project file. No HTTP messages are kept here.
 */
public final class Trail {
    static final int MAX_SEEDS = 1000;
    static final int MAX_SINKS_PER_SEED = 50;
    /** Sink entries kept over all seeds; beyond it the oldest seeds are forgotten first. */
    static final int MAX_SINKS_TOTAL = 10_000;
    /** Sink keys and labels are short derived strings; longer ones (very long URLs) are cut. */
    static final int MAX_TEXT = 400;

    /** One tracked input: the parameter of a request into which a marker (and optionally a probe) was written. */
    public static final class Seed {
        public final int id;
        public final String marker;
        volatile String probe;
        public final String method, url, param, paramType, fingerprint;
        public final long created;
        final List<String> sinkKeys = new ArrayList<>();
        final List<String> sinkLabels = new ArrayList<>();

        Seed(int id, String marker, String probe, String method, String url, String param, String paramType, String fingerprint, long created) {
            this.id = id; this.marker = marker; this.probe = probe; this.method = method; this.url = url;
            this.param = param; this.paramType = paramType; this.fingerprint = fingerprint; this.created = created;
        }

        public String probe() { return probe; }

        public String label() { return method + " " + url + " · " + param + " (" + paramType + ")"; }

        public String origin() {
            int s = url.indexOf("://");
            if (s < 0) return url;
            int e = url.indexOf('/', s + 3);
            return e < 0 ? url : url.substring(0, e);
        }
    }

    /** A marker found in a response, resolved to its seed. */
    public record Ref(Seed seed, boolean probe) {}

    private final LinkedHashMap<Integer, Seed> seeds = new LinkedHashMap<>();
    private final ConcurrentHashMap<String, Ref> index = new ConcurrentHashMap<>();
    private int nextId = 1;
    private int totalSinks;

    public synchronized Seed add(String marker, String method, String url, String param, String paramType, String fingerprint) {
        Seed s = new Seed(nextId++, marker, null, method, url, param, paramType, fingerprint == null ? "" : fingerprint, System.currentTimeMillis());
        put(s);
        return s;
    }

    private void put(Seed s) {
        seeds.put(s.id, s);
        totalSinks += s.sinkKeys.size();
        index.put(s.marker, new Ref(s, false));
        if (s.probe != null) index.put(s.probe, new Ref(s, true));
        while (seeds.size() > MAX_SEEDS) evictOldest(null);
        while (totalSinks > MAX_SINKS_TOTAL && evictOldest(s)) { /* keep evicting */ }
    }

    /** Forgets the oldest seed other than {@code keep}; false when there is none. */
    private boolean evictOldest(Seed keep) {
        Iterator<Seed> it = seeds.values().iterator();
        while (it.hasNext()) {
            Seed old = it.next();
            if (old == keep) continue;
            it.remove();
            totalSinks -= old.sinkKeys.size();
            index.remove(old.marker);
            if (old.probe != null) index.remove(old.probe);
            return true;
        }
        return false;
    }

    /** Total sink entries held (bounded by {@link #MAX_SINKS_TOTAL}). */
    public synchronized int sinkCount() {
        return totalSinks;
    }

    static String cut(String v) {
        return v == null || v.length() <= MAX_TEXT ? v : v.substring(0, MAX_TEXT) + "…";
    }

    /** Takes over every seed (with its sinks) of a trail restored from the project file. */
    public synchronized void restoreFrom(Trail other) {
        for (Seed s : other.seeds()) put(s);
        nextId = Math.max(nextId, other.nextId);
    }

    public synchronized void setProbe(Seed s, String probe) {
        s.probe = probe;
        if (seeds.containsKey(s.id)) index.put(probe, new Ref(s, true));
    }

    public Ref lookup(String token) {
        return token == null ? null : index.get(token);
    }

    public boolean isEmpty() {
        return index.isEmpty();
    }

    public synchronized int size() {
        return seeds.size();
    }

    /** Records a sink for the seed; false when this exact sink was already recorded (de-duplication). */
    public synchronized boolean addSink(Seed s, String key, String label) {
        key = cut(key);
        if (s.sinkKeys.contains(key)) return false;
        s.sinkKeys.add(key);
        s.sinkLabels.add(cut(label));
        boolean live = seeds.get(s.id) == s;
        if (live) totalSinks++;
        while (s.sinkKeys.size() > MAX_SINKS_PER_SEED) {
            s.sinkKeys.remove(0);
            s.sinkLabels.remove(0);
            if (live) totalSinks--;
        }
        while (live && totalSinks > MAX_SINKS_TOTAL && evictOldest(s)) { /* keep evicting */ }
        return true;
    }

    public synchronized List<String> sinkLabels(Seed s) {
        return new ArrayList<>(s.sinkLabels);
    }

    public synchronized List<Seed> seeds() {
        return new ArrayList<>(seeds.values());
    }

    public synchronized Set<String> origins() {
        Set<String> out = new LinkedHashSet<>();
        for (Seed s : seeds.values()) out.add(s.origin());
        return out;
    }

    public synchronized void clear() {
        seeds.clear();
        index.clear();
        totalSinks = 0;
    }

    // ------------------------------------------------------------------ persistence

    public synchronized String toJson() {
        List<Object> list = new ArrayList<>();
        for (Seed s : seeds.values()) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("id", (long) s.id);
            o.put("marker", s.marker);
            if (s.probe != null) o.put("probe", s.probe);
            o.put("method", s.method);
            o.put("url", s.url);
            o.put("param", s.param);
            o.put("type", s.paramType);
            o.put("fp", s.fingerprint);
            o.put("created", s.created);
            o.put("sinkKeys", new ArrayList<Object>(s.sinkKeys));
            o.put("sinkLabels", new ArrayList<Object>(s.sinkLabels));
            list.add(o);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("next", (long) nextId);
        root.put("seeds", list);
        return MiniJson.compact(root);
    }

    public static Trail fromJson(String json) {
        Trail t = new Trail();
        Map<String, Object> root = MiniJson.asObject(MiniJson.tryParse(json));
        if (root == null) return t;
        List<Object> list = MiniJson.asList(root.get("seeds"));
        if (list != null) {
            for (Object x : list) {
                Map<String, Object> o = MiniJson.asObject(x);
                if (o == null) continue;
                String marker = str(o.get("marker"));
                if (!Markers.isMarker(marker)) continue;
                String probe = str(o.get("probe"));
                Seed s = new Seed((int) num(o.get("id")), marker, Markers.isMarker(probe) ? probe : null,
                        str(o.get("method")), str(o.get("url")), str(o.get("param")), str(o.get("type")),
                        str(o.get("fp")), num(o.get("created")));
                List<Object> keys = MiniJson.asList(o.get("sinkKeys"));
                List<Object> labels = MiniJson.asList(o.get("sinkLabels"));
                if (keys != null && labels != null && keys.size() == labels.size()) {
                    int from = Math.max(0, keys.size() - MAX_SINKS_PER_SEED);
                    for (int i = from; i < keys.size(); i++) { s.sinkKeys.add(cut(str(keys.get(i)))); s.sinkLabels.add(cut(str(labels.get(i)))); }
                }
                t.put(s);
                t.nextId = Math.max(t.nextId, s.id + 1);
            }
        }
        t.nextId = Math.max(t.nextId, (int) num(root.get("next")));
        return t;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static long num(Object o) {
        if (o instanceof Number n) return n.longValue();
        try { return o == null ? 0 : Long.parseLong(String.valueOf(o)); } catch (NumberFormatException e) { return 0; }
    }
}
