package io.github.begdebekir.burp.inputtrail;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.sitemap.SiteMapFilter;
import burp.api.montoya.sitemap.SiteMapNode;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * InputTrail — maps where a stored input resurfaces in OTHER responses of the application (second-order sinks).
 *
 * <p>A unique marker is written into a chosen input. Later responses of other endpoints — another page, another
 * user's or an administrator's view, a JSON API, a CSV export, a response header — are searched for live markers. A
 * marker that surfaces in a response whose own request did not carry it is a <b>sink</b>: the value was stored and is
 * rendered elsewhere. Each sink is classified by output context and by who sees it, and an optional inert character
 * probe decides whether a stored XSS or CSV formula-injection path exists. Plain reflections in the immediate response
 * are deliberately ignored.</p>
 *
 * <p>Where the work happens:</p>
 * <ul>
 *   <li>{@link Watcher} (HTTP handler) only records lightweight facts: whether a response contains the marker prefix
 *       (Burp's own byte search, no regex, no body decoding) and whether a Proxy request is an in-scope form
 *       submission for opt-in auto-tracking. Anything else is handed to a worker through a bounded queue
 *       ({@link #MAX_PENDING}); it never parses a body itself.</li>
 *   <li>{@link Passive} (passive scan check) classifies the sinks in responses Burp already captured. It never sends a
 *       request.</li>
 *   <li>{@link Active} (active scan check, per request) seeds markers into an audited POST / PUT / PATCH request once
 *       per endpoint and re-fetches the page the form was submitted from, with the scanner's connection. The
 *       context-menu action runs the same engine ({@link Run}).</li>
 * </ul>
 *
 * <p>Why some findings are still added to the site map directly: a stored value usually surfaces minutes later, in an
 * unrelated response (another user browsing, an export opened later, a manual re-check), not within the scan task
 * that wrote it. Findings from those responses — the HTTP handler hand-off for Burp Suite Community, the explicit
 * site-map / page re-checks and the context-menu action — are added with {@code api.siteMap().add()}, and any failure
 * is logged. Findings made inside a scan check are returned in its {@link AuditResult}.</p>
 *
 * <p>No HTTP message is kept in a long-lived collection: the trail holds short strings and is size-capped
 * ({@link Trail}), evidence lives in the results tables (temp files), and the handler queue is bounded.</p>
 */
public class InputTrailExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "InputTrail – Stored Input & Second-Order Sink Mapper";
    static final String TAB = "InputTrail";
    static final String TRAIL_KEY = "inputtrail.trail";
    static final String DEFAULT_SKIP = "csrf|xsrf|token|nonce|captcha|password|passwd|pwd|otp|_method|submit|viewstate|eventvalidation";
    static final Pattern UNSAFE_GET = Pattern.compile("(?i)(log-?out|sign-?out|log-?off|delete|remove|destroy|unsubscribe|revoke|reset)");
    /** Responses handed from the HTTP handler to the workers and not yet processed; more are counted and dropped. */
    static final int MAX_PENDING = 64;
    /** Endpoint signatures remembered for auto-tracking / scan seeding (the auto-track limit is lower). */
    static final int MAX_SIGNATURES = 1000;

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Workers, the scan
     * checks and the HTTP handler receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(boolean probe, boolean autoTrack, boolean scanSeed, boolean referer, boolean scopeOnly,
                    boolean reportIssues, String skip, int delayMs, int sweepLimit, int autoLimit) {
        static final Settings DEFAULTS = new Settings(false, false, true, true, true, true, DEFAULT_SKIP, 0, 200, 25);

        /** The parameter-name skip pattern; the default list when the setting is not a valid regular expression. */
        Pattern skipPattern() {
            return compileSkip(skip);
        }
    }

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; read by the scan checks and the handler. */
    private volatile Settings current = Settings.DEFAULTS;

    private MontoyaApi api;
    private ExecutorService pool;
    private final Trail trail = new Trail();
    private volatile ResultsTable sinks;
    private volatile ResultsTable inputs;
    private final AtomicInteger sinkCounter = new AtomicInteger();
    private final AtomicInteger inputCounter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private final AtomicInteger dropped = new AtomicInteger();
    private final AtomicInteger pending = new AtomicInteger();
    private final AtomicInteger autoTracked = new AtomicInteger();
    /** "METHOD origin/path [params]" of endpoints already auto-tracked or seeded by a scan (bounded). */
    private final Set<String> autoSignatures = Collections.synchronizedSet(Collections.newSetFromMap(new LinkedHashMap<>(64, 0.75f, false) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) { return size() > MAX_SIGNATURES; }
    }));
    private volatile boolean unloading;

    private JCheckBox probe;
    private JCheckBox autoTrack;
    private JCheckBox scanSeed;
    private JCheckBox refetchReferer;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JTextField skipParams;
    private JLabel skipProblem;
    private JSpinner delayMs;
    private JSpinner sweepMax;
    private JSpinner autoMax;
    private volatile JLabel stats;
    private volatile JTree tree;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "inputtrail", 3);
        current = savedSettings();
        String bad = skipError(current.skip());
        if (bad != null) api.logging().logToError(TAB + ": saved \"Never mark parameters\" setting is invalid (" + bad + "); the default list is used.");
        loadTrail();
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
            refreshTree();
        });
        api.http().registerHttpHandler(new Watcher());
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            unloading = true;
            if (pool != null) pool.shutdownNow();
            try {
                saveTrail(true);
                ResultsTable s = sinks, i = inputs;
                if (s != null) s.saveNow();
                if (i != null) i.saveNow();
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": could not save state on unload: " + t, t);
            }
            trail.clear();
            autoSignatures.clear();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a request that stores a value and choose "
                + "\"InputTrail: track this input\", then browse the application (also as other users, and its exports): "
                + "InputTrail lists every OTHER response where the stored value resurfaces.");
    }

    // ------------------------------------------------------------------ persistence of the trail

    private void loadTrail() {
        try {
            var data = api.persistence().extensionData();
            String json = data == null ? null : data.getString(TRAIL_KEY);
            if (json != null) trail.restoreFrom(Trail.fromJson(json));
        } catch (Throwable t) {
            api.logging().logToError(TAB + ": could not restore tracked inputs from the project: " + t, t);
        }
    }

    /** Saves the trail; once the extension is unloading only the unload handler itself ({@code force}) may write. */
    private void saveTrail(boolean force) {
        if (unloading && !force) return;
        try {
            var data = api.persistence().extensionData();
            if (data != null) data.setString(TRAIL_KEY, trail.toJson());
        } catch (Throwable t) {
            failures.incrementAndGet();
            api.logging().logToError(TAB + ": could not save tracked inputs to the project: " + t, t);
        }
    }

    // ------------------------------------------------------------------ settings and UI

    private Settings savedSettings() {
        return new Settings(Ui.prefBool(api, "it.probe", false), Ui.prefBool(api, "it.auto", false),
                Ui.prefBool(api, "it.scanseed", true), Ui.prefBool(api, "it.referer", true),
                Ui.prefBool(api, "it.scope", true), Ui.prefBool(api, "it.issues", true),
                Ui.pref(api, "it.skip", DEFAULT_SKIP),
                clamp(parseInt(Ui.pref(api, "it.delay", "0"), 0), 0, 60000),
                clamp(parseInt(Ui.pref(api, "it.sweep", "200"), 200), 1, 5000),
                clamp(parseInt(Ui.pref(api, "it.automax", "25"), 25), 1, 1000));
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        if (probe == null) return current;
        return new Settings(probe.isSelected(), autoTrack.isSelected(), scanSeed.isSelected(), refetchReferer.isSelected(),
                scopeOnly.isSelected(), reportIssues.isSelected(), skipParams.getText(),
                (Integer) delayMs.getValue(), (Integer) sweepMax.getValue(), (Integer) autoMax.getValue());
    }

    private JComponent buildUi() {
        Settings s = current;
        probe = new JCheckBox("Send an inert character probe to test which characters survive (one extra request per tracked input)", s.probe());
        probe.setToolTipText("Opt-in. After the marker, InputTrail writes a second marker separated by single characters "
                + "(= < > \" ' ` \\ / ( ) { } $ ; -). No script, tag name or event handler is ever sent.");
        probe.putClientProperty("html.disable", Boolean.TRUE);
        autoTrack = new JCheckBox("Automatically track in-scope Proxy form submissions (replays each endpoint once with markers)", s.autoTrack());
        scanSeed = new JCheckBox("Seed markers during active scans (POST/PUT/PATCH, once per endpoint, Burp Suite Professional)", s.scanSeed());
        scanSeed.setToolTipText("When Burp's active scanner audits a form submission, InputTrail writes markers into it once per endpoint "
                + "(up to the auto-track limit) and re-checks the page the form was submitted from.");
        refetchReferer = new JCheckBox("Re-fetch the Referer page after tracking", s.referer());
        scopeOnly = new JCheckBox("Only scan in-scope responses", s.scopeOnly());
        reportIssues = new JCheckBox("Report findings as Burp issues", s.reportIssues());
        skipParams = new JTextField(s.skip(), 40);
        skipParams.setToolTipText("Regular expression of parameter names never marked by \"track all\", auto-tracking or scan seeding (CSRF tokens, passwords...).");
        skipProblem = Ui.plainLabel(" ");
        skipProblem.setForeground(new Color(0xC0, 0x30, 0x30));
        delayMs = new JSpinner(new SpinnerNumberModel(s.delayMs(), 0, 60000, 50));
        sweepMax = new JSpinner(new SpinnerNumberModel(s.sweepLimit(), 1, 5000, 10));
        autoMax = new JSpinner(new SpinnerNumberModel(s.autoLimit(), 1, 1000, 5));
        autoMax.setToolTipText("Endpoints tracked automatically, by Proxy auto-tracking and active-scan seeding together.");
        stats = Ui.plainLabel(" ");
        for (JCheckBox b : List.of(probe, autoTrack, scanSeed, refetchReferer, scopeOnly, reportIssues)) b.addItemListener(e -> saveSettings());
        for (JSpinner sp : List.of(delayMs, sweepMax, autoMax)) sp.addChangeListener(e -> saveSettings());
        skipParams.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { saveSettings(); }
            @Override public void removeUpdate(DocumentEvent e) { saveSettings(); }
            @Override public void changedUpdate(DocumentEvent e) { saveSettings(); }
        });
        showProblems();
        JButton sweep = Ui.button("Re-check the site map now", e -> sweepSiteMap());
        sweep.setToolTipText("Re-requests in-scope GET pages of the site map (up to the limit, skipping logout/delete-like URLs) and searches them for live markers.");
        JButton forget = Ui.button("Forget tracked inputs", e -> {
            int ok = JOptionPane.showConfirmDialog(Ui.parent(api, stats), "Stop tracking every marker? Results stay in the tables.",
                    TAB, JOptionPane.OK_CANCEL_OPTION);
            if (ok == JOptionPane.OK_OPTION) {
                trail.clear();
                Workers.run(api, pool, () -> saveTrail(false));
                refreshTree();
                updateStats();
            }
        });

        JPanel left = Ui.stack(
                Ui.row(probe),
                Ui.row(autoTrack),
                Ui.row(scanSeed),
                Ui.row(refetchReferer, scopeOnly, reportIssues),
                Ui.field("Never mark parameters matching: ", skipParams),
                skipProblem);
        JPanel right = Ui.stack(
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Site-map re-check limit (pages): ", sweepMax),
                Ui.field("Auto-track limit (endpoints): ", autoMax),
                Ui.row(sweep, forget),
                Ui.row(stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        ResultsTable sk = new ResultsTable(api,
                new String[]{"#", "Sink (shown at)", "Source (written at)", "Parameter", "Context", "Viewer", "Survived", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class, String.class});
        sk.persistIn("sinks");
        sk.setReportTitle("InputTrail — where stored input resurfaces (second-order sinks)");
        sk.setColumnWidths(40, 300, 300, 90, 220, 150, 140, 190);

        ResultsTable in = new ResultsTable(api,
                new String[]{"#", "Method", "Source URL", "Parameter", "Marker", "Probe marker", "Status", "Origin"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class, String.class});
        in.persistIn("inputs");
        in.setReportTitle("InputTrail — tracked inputs");
        in.setColumnWidths(40, 60, 380, 110, 110, 110, 70, 80);

        JTree tr = new JTree(new DefaultTreeModel(new DefaultMutableTreeNode("Tracked inputs")));
        tr.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // labels contain URLs and names from HTTP traffic
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });
        sinks = sk;
        inputs = in;
        tree = tr;

        // Rows restored from the project are added on the EDT after this method: continue numbering after them.
        Ui.later(() -> {
            sinkCounter.accumulateAndGet(sk.rowCount(), Math::max);
            inputCounter.accumulateAndGet(in.rowCount(), Math::max);
            updateStats();
        });

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Sinks", sk);
        tabs.addTab("Trail (source → sinks)", new JScrollPane(tr));
        tabs.addTab("Tracked inputs", in);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("InputTrail — where does a stored value resurface in OTHER responses?",
                "Right-click a request that stores data → <b>InputTrail: track this input</b>. A unique marker is written into the input; "
                        + "every <b>other</b> response that later shows it (another page, another user's or an admin view, a JSON API, a CSV "
                        + "export, a header) is a <b>second-order sink</b>, classified by output context and viewer. Immediate reflections "
                        + "are ignored. <b>STORED XSS</b> / <b>CSV INJECTION</b> = the inert probe's breakout characters survive at the sink."),
                BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        updateStats();
        return root;
    }

    /** Validates, snapshots and persists the settings. Runs on the EDT (component listeners). */
    private void saveSettings() {
        Settings s = settings();
        current = s;
        showProblems();
        Ui.savePrefBool(api, "it.probe", s.probe());
        Ui.savePrefBool(api, "it.auto", s.autoTrack());
        Ui.savePrefBool(api, "it.scanseed", s.scanSeed());
        Ui.savePrefBool(api, "it.referer", s.referer());
        Ui.savePrefBool(api, "it.scope", s.scopeOnly());
        Ui.savePrefBool(api, "it.issues", s.reportIssues());
        Ui.savePref(api, "it.delay", String.valueOf(s.delayMs()));
        Ui.savePref(api, "it.sweep", String.valueOf(s.sweepLimit()));
        Ui.savePref(api, "it.automax", String.valueOf(s.autoLimit()));
        Ui.savePref(api, "it.skip", s.skip());
    }

    /** Shows an invalid skip pattern next to its field. Must be called on the EDT. */
    private void showProblems() {
        if (skipProblem == null) return;
        String bad = skipError(skipParams.getText());
        skipProblem.setText(bad == null ? " " : "Invalid regular expression (" + bad + "): the default list is used instead.");
    }

    /** Null when the skip setting is a valid regular expression (or blank), otherwise a short description of the error. */
    static String skipError(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            Pattern.compile(s.trim());
            return null;
        } catch (PatternSyntaxException e) {
            return e.getDescription() + " near index " + e.getIndex();
        }
    }

    static Pattern compileSkip(String s) {
        try {
            return s == null || s.isBlank() ? null : Pattern.compile("(?i)(" + s.trim() + ")");
        } catch (PatternSyntaxException e) {
            return Pattern.compile("(?i)(" + DEFAULT_SKIP + ")"); // shown in red next to the field and logged when used
        }
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private void updateStats() {
        Ui.later(() -> {
            JLabel l = stats;
            if (l == null) return;
            String text = "Tracked inputs: " + trail.size() + " | Sinks: " + sinkCounter.get() + " | Findings: " + findings.get();
            if (failures.get() > 0) text += " | Failures: " + failures.get() + " (see the Errors tab)";
            if (dropped.get() > 0) text += " | Skipped while busy: " + dropped.get();
            l.setText(text);
            l.setForeground(failures.get() > 0 ? new Color(0xC0, 0x30, 0x30) : UIManager.getColor("Label.foreground"));
        });
    }

    private void refreshTree() {
        List<Trail.Seed> all = trail.seeds();
        List<List<String>> labels = new ArrayList<>();
        for (Trail.Seed s : all) labels.add(trail.sinkLabels(s));
        Ui.later(() -> {
            JTree t = tree;
            if (t == null) return;
            DefaultMutableTreeNode root = new DefaultMutableTreeNode("Tracked inputs (" + all.size() + ")");
            for (int i = 0; i < all.size(); i++) {
                Trail.Seed s = all.get(i);
                List<String> ls = labels.get(i);
                DefaultMutableTreeNode n = new DefaultMutableTreeNode(s.label() + " · " + s.marker + " · "
                        + (ls.isEmpty() ? "no sink yet" : ls.size() + " sink" + (ls.size() == 1 ? "" : "s")));
                for (String l : ls) n.add(new DefaultMutableTreeNode("→ " + l));
                root.add(n);
            }
            t.setModel(new DefaultTreeModel(root));
            for (int r = 0; r < t.getRowCount() && r < 400; r++) t.expandRow(r);
        });
    }

    private void fail(String what, Throwable t) {
        failures.incrementAndGet();
        api.logging().logToError(TAB + ": " + what + ": " + t, t);
        updateStats();
    }

    // ------------------------------------------------------------------ parameters

    /**
     * Parameters InputTrail can mark: URL, body, JSON string values and XML. Cookies and file parts are left alone.
     * With {@code only} (keys "TYPE:name") exactly those are returned, skip list ignored (an explicit user choice).
     */
    static List<ParsedHttpParameter> candidates(HttpRequest req, Set<String> only, Pattern skip) {
        List<ParsedHttpParameter> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        byte[] raw = null;
        for (ParsedHttpParameter p : req.parameters()) {
            HttpParameterType t = p.type();
            if (t != HttpParameterType.URL && t != HttpParameterType.BODY && t != HttpParameterType.JSON && t != HttpParameterType.XML) continue;
            String key = paramKey(p);
            if (!seen.add(key)) continue;
            if (t == HttpParameterType.JSON) {
                if (raw == null) raw = req.toByteArray().getBytes();
                int s = p.valueOffsets().startIndexInclusive();
                if (s <= 0 || s > raw.length || raw[s - 1] != '"') continue; // numbers, booleans, null: changing the type breaks the request
            }
            if (only != null) {
                if (only.contains(key)) out.add(p);
                continue;
            }
            if (Markers.isMarker(p.value())) continue;
            if (skip != null && skip.matcher(p.name()).find()) continue;
            out.add(p);
        }
        return out;
    }

    static String paramKey(ParsedHttpParameter p) {
        return p.type().name() + ":" + p.name();
    }

    static HttpRequest withValue(HttpRequest r, HttpParameterType type, String name, String value) {
        ParsedHttpParameter p = r.parameter(name, type);
        return p == null ? r : Net.withParamValue(r, p, value);
    }

    /** Short fingerprint of the request's credentials (Cookie + Authorization), empty when it carries none. */
    static String fingerprint(HttpRequest r) {
        String c = r.headerValue("Cookie");
        String a = r.headerValue("Authorization");
        if (Text.isBlank(c) && Text.isBlank(a)) return "";
        return Text.hash("SHA-256", (c == null ? "" : c.trim()) + "\n" + (a == null ? "" : a.trim())).substring(0, 16);
    }

    static boolean isWrite(String method) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return m.equals("POST") || m.equals("PUT") || m.equals("PATCH");
    }

    /** Endpoint signature used to auto-track / scan-seed each form once: method, origin, path and parameter names. */
    static String signature(HttpRequest req, List<ParsedHttpParameter> ps) {
        List<String> names = new ArrayList<>();
        for (ParsedHttpParameter p : ps) names.add(paramKey(p));
        Collections.sort(names);
        return req.method().toUpperCase(Locale.ROOT) + " " + Net.origin(req) + req.pathWithoutQuery() + " " + names;
    }

    /** Claims one slot of the shared auto-track budget for this endpoint; false when seen before or the budget is spent. */
    private boolean claimEndpoint(String sig, int limit) {
        synchronized (autoSignatures) {
            if (autoTracked.get() >= limit || autoSignatures.contains(sig)) return false;
            autoSignatures.add(sig);
            autoTracked.incrementAndGet();
            return true;
        }
    }

    // ------------------------------------------------------------------ engine

    /**
     * One unit of work with a settings snapshot and the {@link Http} to send with: Burp's scanner connection for the
     * active check, {@code api.http()} for the context menu and re-checks, none for the passive check (which never
     * sends). Collects the scanner issues for the findings it makes.
     */
    private final class Run {
        final Settings s;
        final Http http;
        final List<AuditIssue> issues = new ArrayList<>();

        Run(Settings s, Http http) {
            this.s = s;
            this.http = http;
        }

        HttpRequestResponse send(HttpRequest req) {
            if (http == null) throw new IllegalStateException("this run may not send requests");
            HttpRequestResponse rr = Net.send(http, req);
            if (s.delayMs() > 0) Workers.sleep(s.delayMs());
            return rr;
        }

        /** Writes markers into the chosen parameters (all candidates when {@code only} is null). */
        void track(HttpRequest req, Set<String> only, String origin) {
            try {
                String bad = only == null ? skipError(s.skip()) : null;
                if (bad != null)
                    api.logging().logToError(TAB + ": the \"Never mark parameters\" pattern is invalid (" + bad + "); the default list was used for "
                            + req.method() + " " + req.url());
                List<ParsedHttpParameter> ps = candidates(req, only, s.skipPattern());
                if (ps.isEmpty()) {
                    log("nothing to track in " + req.method() + " " + req.url() + " (no markable parameter).");
                    return;
                }
                String fp = fingerprint(req);
                List<Trail.Seed> seeds = new ArrayList<>();
                HttpRequest marked = req;
                for (ParsedHttpParameter p : ps) {
                    String m = Markers.marker();
                    // Registered before sending, so a page rendered while the request is in flight is matched too.
                    seeds.add(trail.add(m, req.method(), req.url(), p.name(), p.type().name(), fp));
                    marked = withValue(marked, p.type(), p.name(), m);
                }
                HttpRequestResponse sent = send(marked);
                if (!Net.ok(sent)) noResponse(marked, "marked request of " + origin + " tracking");
                HttpRequestResponse probeRr = null;
                if (s.probe()) {
                    HttpRequest pr = req;
                    for (int i = 0; i < ps.size(); i++) {
                        String pm = Markers.marker();
                        trail.setProbe(seeds.get(i), pm);
                        pr = withValue(pr, ps.get(i).type(), ps.get(i).name(), Markers.probe(pm));
                    }
                    probeRr = send(pr);
                    if (!Net.ok(probeRr)) noResponse(pr, "inert probe of " + origin + " tracking");
                }
                ResultsTable in = inputs;
                for (Trail.Seed seed : seeds) {
                    LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
                    if (sent != null) msgs.put("Marked request", Issues.markRequest(sent, seed.marker));
                    if (probeRr != null && seed.probe() != null) msgs.put("Probe request", Issues.markRequest(probeRr, seed.probe()));
                    // The tracked-inputs table keeps this evidence in temp files; sinks look it up there by marker.
                    if (in != null) in.add(new Object[]{inputCounter.incrementAndGet(), seed.method, seed.url, seed.param + " (" + seed.paramType + ")",
                            seed.marker, seed.probe() == null ? "—" : seed.probe(), sent == null ? "no response" : String.valueOf(Net.status(sent)), origin},
                            sent == null ? ResultsTable.YELLOW : null, msgs);
                }
                log("tracking " + seeds.size() + " input(s) of " + req.method() + " " + req.url() + " (" + origin + ")");
                saveTrail(false);
                refreshTree();
                updateStats();
                flushEdt(); // the evidence rows above are added on the EDT; sinks found next attach them
                if (s.referer()) refetchReferer(req);
            } catch (RuntimeException t) {
                fail("error tracking " + req.method() + " " + req.url() + " (" + origin + ")", t);
            }
        }

        /** The page a form was submitted from is the most common place its value shows up: fetch it once (GET). */
        void refetchReferer(HttpRequest req) {
            String ref = req.headerValue("Referer");
            String origin = Net.origin(req);
            if (Text.isBlank(ref) || !(ref.startsWith(origin + "/") || ref.equals(origin))) return;
            if (UNSAFE_GET.matcher(ref).find() || !Markers.tokens(ref).isEmpty()) return;
            if (s.scopeOnly() && !api.scope().isInScope(ref)) return;
            String path = ref.substring(origin.length());
            if (path.isEmpty()) path = "/";
            StringBuilder raw = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: " + req.headerValue("Host") + "\r\n");
            for (String h : List.of("Cookie", "Authorization", "User-Agent")) {
                String v = req.headerValue(h);
                if (v != null) raw.append(h).append(": ").append(v).append("\r\n");
            }
            raw.append("\r\n");
            HttpRequest get = HttpRequest.httpRequest(req.httpService(), raw.toString());
            HttpRequestResponse rr = send(get);
            if (Net.ok(rr)) scan(rr.request(), rr.response(), "Referer re-check");
            else noResponse(get, "Referer re-check");
        }

        void recheck(List<HttpRequest> reqs, String via) {
            for (HttpRequest r : reqs) {
                if (Thread.currentThread().isInterrupted()) return;
                HttpRequestResponse rr = send(r);
                if (Net.ok(rr)) scan(rr.request(), rr.response(), via);
                else noResponse(r, via);
            }
            updateStats();
        }

        /** Searches one response for live markers and records every new sink. Never sends a request. */
        void scan(HttpRequest req, HttpResponse resp, String via) {
            if (req == null || resp == null || trail.isEmpty()) return;
            if (s.scopeOnly() && !api.scope().isInScope(req.url())) return;
            try {
                String reqText = req.toString();
                String body = resp.bodyToString();
                Map<Integer, Trail.Seed> seedsHit = new LinkedHashMap<>();
                Map<Integer, String[]> present = new LinkedHashMap<>(); // seed id -> [marker or null, probe or null]
                for (String tok : Markers.tokens(body)) {
                    Trail.Ref ref = trail.lookup(tok);
                    if (ref == null || reqText.contains(tok)) continue; // carried by this very request = reflection, not a sink
                    seedsHit.put(ref.seed().id, ref.seed());
                    present.computeIfAbsent(ref.seed().id, k -> new String[2])[ref.probe() ? 1 : 0] = tok;
                }
                List<Object[]> headerHits = new ArrayList<>(); // [seed, assessment, token]
                for (HttpHeader h : resp.headers()) {
                    for (String tok : Markers.tokens(h.value())) {
                        Trail.Ref ref = trail.lookup(tok);
                        if (ref == null || reqText.contains(tok)) continue;
                        headerHits.add(new Object[]{ref.seed(), Sinks.header(h.name(), h.value(), tok, ref.probe()), tok});
                    }
                }
                if (seedsHit.isEmpty() && headerHits.isEmpty()) return;
                Sinks.Kind kind = Sinks.kind(resp.headerValue("Content-Type"), resp.headerValue("Content-Disposition"), req.path(), body);
                HttpRequestResponse sinkRr = HttpRequestResponse.httpRequestResponse(req, resp);
                for (Map.Entry<Integer, Trail.Seed> e : seedsHit.entrySet()) {
                    String[] mp = present.get(e.getKey());
                    for (Sinks.Assessment a : Sinks.analyze(kind, body, mp[0], mp[1]))
                        record(e.getValue(), a, req, sinkRr, a.fromProbe() ? mp[1] : mp[0], via);
                }
                for (Object[] h : headerHits) record((Trail.Seed) h[0], (Sinks.Assessment) h[1], req, sinkRr, (String) h[2], via);
            } catch (RuntimeException t) {
                fail("could not analyse " + req.method() + " " + req.url() + " (" + via + ")", t);
            }
        }

        private void record(Trail.Seed seed, Sinks.Assessment a, HttpRequest req, HttpRequestResponse sinkRr, String token, String via) {
            String sinkUrl = req.url();
            int q = sinkUrl.indexOf('?');
            String sinkNoQuery = q < 0 ? sinkUrl : sinkUrl.substring(0, q);
            String viewer = Sinks.viewer(seed.fingerprint, fingerprint(req), req.pathWithoutQuery());
            String key = req.method() + " " + sinkNoQuery + "|" + a.key() + "|" + a.verdict().name();
            String label = a.verdict().label + " · " + req.method() + " " + sinkNoQuery + " · " + a.contextLabel() + " · " + viewer;
            if (!trail.addSink(seed, key, label)) return;
            HttpRequestResponse[] ev = sourceEvidence(seed);
            HttpRequestResponse marked = Issues.markResponse(sinkRr, token);
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            if (ev[0] != null) msgs.put("Source: marked request", ev[0]);
            if (ev[1] != null) msgs.put("Source: probe request", ev[1]);
            msgs.put("Sink: " + req.method() + " " + Text.truncate(req.pathWithoutQuery(), 60), marked);
            Color color = a.verdict().finding ? ResultsTable.RED : a.verdict() == Sinks.Verdict.UNTESTED ? ResultsTable.YELLOW : null;
            int n = sinkCounter.incrementAndGet();
            ResultsTable t = sinks;
            if (t != null) t.add(new Object[]{n, req.method() + " " + sinkUrl, seed.method + " " + seed.url,
                    seed.param, a.contextLabel(), viewer, Markers.describe(a.survived()), a.verdict().label}, color, msgs);
            log("sink (" + via + "): " + seed.param + " of " + seed.method + " " + seed.url + " → " + label);
            if (a.verdict().finding) {
                findings.incrementAndGet();
                if (s.reportIssues()) issues.add(issue(seed, a, req, marked, ev, viewer));
            }
            saveTrail(false);
            refreshTree();
            updateStats();
        }
    }

    /** A request of a run got no response: counted in the tab and logged with its phase. */
    private void noResponse(HttpRequest req, String phase) {
        failures.incrementAndGet();
        api.logging().logToError(TAB + ": no response to " + req.method() + " " + req.url() + " (" + phase + ")");
        updateStats();
    }

    /**
     * The marked and probe requests of a seed, read back from the tracked-inputs table (whose evidence is kept in
     * Burp temp files), so no HTTP message is held in a collection of this class. Entries may be null.
     */
    private HttpRequestResponse[] sourceEvidence(Trail.Seed seed) {
        HttpRequestResponse[] out = new HttpRequestResponse[2];
        ResultsTable in = inputs;
        if (in == null) return out;
        for (ResultsTable.Row r : in.rows()) {
            if (!seed.marker.equals(String.valueOf(r.value(4)))) continue;
            out[0] = r.messages().get("Marked request");
            out[1] = r.messages().get("Probe request");
            break;
        }
        return out;
    }

    /** Waits until Swing work queued so far (table rows) has run. Called on worker threads only. */
    private void flushEdt() {
        if (SwingUtilities.isEventDispatchThread()) return;
        try {
            SwingUtilities.invokeAndWait(() -> {});
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (InvocationTargetException e) {
            api.logging().logToError(TAB + ": Swing event thread task failed: " + e.getCause(), e.getCause());
        }
    }

    private AuditIssue issue(Trail.Seed seed, Sinks.Assessment a, HttpRequest req, HttpRequestResponse sinkRr, HttpRequestResponse[] ev, String viewer) {
        boolean csv = a.verdict() == Sinks.Verdict.CSV_INJECTION;
        String src = "<b>" + Text.html(seed.param) + "</b> of <b>" + Text.html(seed.method + " " + seed.url) + "</b>";
        String sink = "<b>" + Text.html(req.method() + " " + req.url()) + "</b>";
        String who = viewer.startsWith("other session")
                ? " The sink was viewed with <b>different credentials</b> than the ones that wrote the value"
                    + (viewer.contains("admin") ? ", on an <b>administrative page</b>" : "") + ", so the payload would reach another user."
                : viewer.contains("admin") ? " The sink is an <b>administrative page</b>." : "";
        String detail = "The value submitted in " + src + " is stored and later returned by " + sink + " in a <b>"
                + Text.html(a.contextLabel()) + "</b> context." + who + "<br><br>"
                + Text.html(a.reason()) + "<br><br>"
                + "Characters that survived unencoded at the sink: " + Issues.code(Markers.describe(a.survived())) + "<br>"
                + "Breaking out of this context needs: " + Issues.code(a.needs()) + "<br><br>"
                + "InputTrail wrote a unique marker into the input and found it in this later response, whose own request did not carry it, "
                + "so this is a stored (second-order) sink rather than an immediate reflection. The marked request, the inert character probe "
                + "and the sink response are attached as evidence.";
        String name, remediation, background;
        AuditIssueSeverity sev;
        AuditIssueConfidence conf;
        if (csv) {
            name = "CSV/formula injection sink";
            sev = AuditIssueSeverity.MEDIUM;
            conf = AuditIssueConfidence.FIRM;
            remediation = "When generating CSV or spreadsheet exports, neutralise every cell that begins with = + - @ tab or carriage return "
                    + "(for example prefix it with a single quote) and quote every cell. Apply this at export time to all user-controlled fields.";
            background = "CSV (formula) injection happens when user-supplied text is exported into a spreadsheet file unchanged. A cell that starts "
                    + "with = + - or @ is evaluated as a formula by Excel, LibreOffice or Google Sheets when another user opens the export, "
                    + "which can leak data from the sheet or abuse legacy features such as DDE.";
        } else {
            name = "Stored/second-order reflection (possible stored XSS)";
            sev = "High".equals(a.severity()) ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM;
            conf = a.verdict() == Sinks.Verdict.STORED_XSS ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE;
            remediation = "Encode stored data for the context in which it is rendered (HTML entity encoding for HTML text and attributes, "
                    + "JavaScript string escaping inside scripts) at output time on every page that displays it, and add a restrictive Content-Security-Policy.";
            background = "Stored (second-order) cross-site scripting happens when input saved by one request is rendered unencoded by a different page, "
                    + "often one viewed by other users or administrators. Checks that only look at the immediate response miss it.";
        }
        return Issues.issue(name, detail, remediation, background, sinkRr, sev, conf, ev[0], ev[1], sinkRr);
    }

    /**
     * Adds the findings of a run that is not a scanner task (context menu, re-checks, HTTP-handler hand-off) to the
     * site map; see the class comment for why these cannot be scan-check results.
     */
    private void publish(Run run) {
        for (AuditIssue i : run.issues) {
            try {
                api.siteMap().add(i);
            } catch (RuntimeException e) {
                failures.incrementAndGet();
                api.logging().logToError(TAB + ": could not add the issue \"" + i.name() + "\" for " + i.baseUrl()
                        + " to the site map (issues need Burp Suite Professional; the result is still in the InputTrail table): " + e);
            }
        }
        updateStats();
    }

    /** Context-menu / re-check work on the pool with settings captured on the EDT; findings go to the site map. */
    private void manual(Settings s, java.util.function.Consumer<Run> work) {
        Workers.run(api, pool, () -> {
            Run run = new Run(s, api.http());
            work.accept(run);
            publish(run);
        });
    }

    // ------------------------------------------------------------------ explicit re-checks

    /** Re-requests in-scope GET pages of the site map for the tracked origins and scans them (explicit action). */
    void sweepSiteMap() {
        Settings s = SwingUtilities.isEventDispatchThread() ? settings() : current;
        manual(s, run -> doSweep(run));
    }

    private void doSweep(Run run) {
        Set<String> origins = trail.origins();
        if (origins.isEmpty()) { log("nothing tracked yet — track an input first."); return; }
        Map<String, HttpRequest> pages = new LinkedHashMap<>();
        int limit = run.s.sweepLimit();
        for (String origin : origins) {
            if (pages.size() >= limit) break;
            // The filter itself caps how many site-map entries are materialised, so large projects are not loaded whole.
            Set<String> accepted = new LinkedHashSet<>();
            int cap = Math.min(limit * 3, 15000);
            SiteMapFilter f = new SiteMapFilter() {
                @Override public boolean matches(SiteMapNode node) {
                    String u = node.url();
                    if (u == null || accepted.size() >= cap || !(u.startsWith(origin + "/") || u.equals(origin))) return false;
                    if (UNSAFE_GET.matcher(u).find() || !Markers.tokens(u).isEmpty()) return false;
                    return accepted.add(u);
                }
            };
            for (HttpRequestResponse rr : api.siteMap().requestResponses(f)) {
                if (pages.size() >= limit) break;
                HttpRequest r = rr.request();
                if (r == null || !r.method().equalsIgnoreCase("GET") || Net.isStatic(r)) continue;
                String u = r.url();
                if (pages.containsKey(u) || !Markers.tokens(r.toString()).isEmpty()) continue;
                if (!api.scope().isInScope(u)) continue;
                pages.put(u, r);
            }
        }
        log("re-checking " + pages.size() + " page(s) for live markers.");
        run.recheck(new ArrayList<>(pages.values()), "site-map re-check");
    }

    // ------------------------------------------------------------------ Burp hooks

    /**
     * Records lightweight facts only: does the response contain the marker prefix (Burp's byte search), and is the
     * Proxy request an in-scope form submission for opt-in auto-tracking. The analysis runs on a worker, through a
     * bounded queue; when it is full the response is counted as skipped (the passive check still sees it).
     */
    private final class Watcher implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            try {
                if (!response.toolSource().isFromTool(ToolType.EXTENSIONS)) {
                    Settings s = current;
                    HttpRequest req = response.initiatingRequest();
                    boolean marker = !trail.isEmpty() && response.contains(Markers.PREFIX, true);
                    boolean auto = s.autoTrack() && response.toolSource().isFromTool(ToolType.PROXY) && isWrite(req.method());
                    if (marker) {
                        String via = response.toolSource().toolType().toolName();
                        handOff(() -> {
                            Run run = new Run(s, null);
                            run.scan(req, response, via);
                            publish(run);
                        });
                    }
                    if (auto) handOff(() -> autoTrack(req, s));
                }
            } catch (RuntimeException t) {
                fail("HTTP handler", t);
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    private void handOff(Runnable r) {
        if (pending.incrementAndGet() > MAX_PENDING) {
            pending.decrementAndGet();
            if (dropped.incrementAndGet() == 1)
                api.logging().logToOutput(TAB + ": busy — responses are being skipped (the count is shown in the tab).");
            updateStats();
            return;
        }
        Workers.run(api, pool, () -> {
            try {
                r.run();
            } finally {
                pending.decrementAndGet();
            }
        });
    }

    /** Auto-tracking (opt-in): a Proxy form submission is replayed once per endpoint with markers. Runs on a worker. */
    private void autoTrack(HttpRequest req, Settings s) {
        if (!api.scope().isInScope(req.url())) return;
        if (!Markers.tokens(req.toString()).isEmpty()) return;
        List<ParsedHttpParameter> ps = candidates(req, null, s.skipPattern());
        if (ps.isEmpty() || !claimEndpoint(signature(req, ps), s.autoLimit())) return;
        Run run = new Run(s, api.http());
        run.track(req, null, "auto");
        publish(run);
    }

    /**
     * Passive scan check (Burp Suite Professional): classifies the sinks of tracked markers in responses Burp captured
     * (Proxy traffic with live passive scanning, the crawler, other tools). Never sends a request.
     */
    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return TAB + " second-order sinks of tracked inputs"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            try {
                if (rr == null || rr.request() == null || !rr.hasResponse() || trail.isEmpty()
                        || !rr.response().contains(Markers.PREFIX, true)) return AuditResult.auditResult();
                Run run = new Run(current, null);
                run.scan(rr.request(), rr.response(), "passive scan");
                return AuditResult.auditResult(run.issues);
            } catch (RuntimeException t) {
                fail("passive check failed for " + (rr == null || rr.request() == null ? "?" : rr.request().url()), t);
                return AuditResult.auditResult();
            }
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    /**
     * Active scan check (Burp Suite Professional), once per audited request: when "Seed markers during active scans"
     * is on, an in-scope POST / PUT / PATCH form is tracked once per endpoint (shared auto-track limit) with the
     * scanner's connection, and the page it was submitted from is re-checked. Sinks found later, in other responses,
     * are reported by the passive check / handler. Never sends DELETE or anything other than the audited request
     * with marker values, plus one GET of its Referer.
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return TAB + " marker seeding for second-order sinks"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            try {
                if (!s.scanSeed() || base == null || base.request() == null || !isWrite(base.request().method()))
                    return AuditResult.auditResult();
                HttpRequest req = base.request();
                if (s.scopeOnly() && !api.scope().isInScope(req.url())) return AuditResult.auditResult();
                if (!Markers.tokens(req.toString()).isEmpty()) return AuditResult.auditResult();
                List<ParsedHttpParameter> ps = candidates(req, null, s.skipPattern());
                if (ps.isEmpty() || !claimEndpoint(signature(req, ps), s.autoLimit())) return AuditResult.auditResult();
                Run run = new Run(s, http);
                run.track(req, null, "active scan");
                return AuditResult.auditResult(run.issues);
            } catch (RuntimeException t) {
                fail("active check failed for " + (base == null || base.request() == null ? "?" : base.request().url()), t);
                return AuditResult.auditResult();
            }
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            sel.removeIf(rr -> rr == null || rr.request() == null);
            if (sel.isEmpty()) return List.of();
            Pattern skip = current.skipPattern();
            List<Component> out = new ArrayList<>();
            if (sel.size() == 1) {
                HttpRequest req = sel.get(0).request();
                List<ParsedHttpParameter> all = candidates(req, null, skip);
                Set<String> keys = new LinkedHashSet<>();
                for (ParsedHttpParameter p : req.parameters()) keys.add(paramKey(p));
                List<ParsedHttpParameter> any = candidates(req, keys, skip);
                if (!any.isEmpty()) {
                    JMenu menu = new JMenu("InputTrail: track this input");
                    if (!all.isEmpty()) {
                        JMenuItem it = new JMenuItem("InputTrail: track all parameters (" + all.size() + ")");
                        // Action listeners run on the EDT: the settings are captured there and handed to the worker.
                        it.addActionListener(e -> { Settings s = settings(); manual(s, run -> run.track(req, null, "manual")); });
                        menu.add(it);
                        menu.addSeparator();
                    }
                    for (ParsedHttpParameter p : any) {
                        JMenuItem it = new JMenuItem("InputTrail: track '" + Text.truncate(p.name(), 40) + "' (" + p.type().name() + ")");
                        it.putClientProperty("html.disable", Boolean.TRUE);
                        String key = paramKey(p);
                        it.addActionListener(e -> { Settings s = settings(); manual(s, run -> run.track(req, Set.of(key), "manual")); });
                        menu.add(it);
                    }
                    out.add(menu);
                }
            } else {
                List<HttpRequest> many = new ArrayList<>();
                for (HttpRequestResponse rr : sel) if (!candidates(rr.request(), null, skip).isEmpty()) many.add(rr.request());
                if (!many.isEmpty()) {
                    JMenuItem it = new JMenuItem("InputTrail: track all parameters of " + many.size() + " requests");
                    it.addActionListener(e -> {
                        Settings s = settings();
                        for (HttpRequest r : many) manual(s, run -> run.track(r, null, "manual"));
                    });
                    out.add(it);
                }
            }
            List<HttpRequest> gets = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr.request().method().equalsIgnoreCase("GET")) gets.add(rr.request());
            if (!gets.isEmpty() && !trail.isEmpty()) {
                JMenuItem re = new JMenuItem("InputTrail: re-check " + (gets.size() == 1 ? "this page" : gets.size() + " pages") + " for markers");
                re.addActionListener(e -> { Settings s = settings(); manual(s, run -> run.recheck(gets, "manual re-check")); });
                out.add(re);
            }
            return out;
        }
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }
}
