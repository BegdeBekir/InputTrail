package io.github.begdebekir.burp.inputtrail;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Set;

/** Offline unit tests of the pure logic: markers, probe survival, context classification, CSV cells, verdicts,
 *  viewer labels and trail persistence. Request-level behaviour is covered by the end-to-end test. */
public final class SelfTest {

    static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    static Sinks.Assessment only(List<Sinks.Assessment> l) {
        return l.size() == 1 ? l.get(0) : null;
    }

    public static void main(String[] args) {
        // ---- markers
        String m = Markers.marker();
        T.check("marker format", m.matches("itr[a-z][a-z0-9]{6}"));
        T.check("marker recognised", Markers.isMarker(m));
        T.check("markers unique", !m.equals(Markers.marker()));
        T.check("non-marker rejected", !Markers.isMarker("hello") && !Markers.isMarker(null));
        String p = Markers.marker();
        String probe = Markers.probe(p);
        T.check("probe starts with a formula trigger", probe.startsWith("=" + p));
        T.check("probe carries no script or tag name", !probe.toLowerCase().contains("script") && !probe.contains("<s") && !probe.contains("on"));
        T.eq("tokens: distinct, ordered", List.of(m, p), Markers.tokens("a " + m + " b " + p + " c " + m));
        T.check("tokens: none in plain text", Markers.tokens("nothing here, itr too short").isEmpty());

        // ---- survival
        T.eq("raw probe: every character survives", Markers.PROBE_CHARS.length, Markers.survived(probe, p, 0).size());
        T.check("escaped probe: < > \" ' do not survive", Markers.survived(esc(probe), p, 0).stream().noneMatch(c -> Set.of("<", ">", "\"", "'").contains(c)));
        T.check("escaped probe: harmless characters still listed", Markers.survived(esc(probe), p, 0).contains("("));
        T.eq("raw probe is one block", 1, Markers.blockStarts(probe, p, 10).size());
        T.eq("escaped probe is one block", 1, Markers.blockStarts(esc(probe), p, 10).size());
        T.eq("two separate copies are two blocks", 2, Markers.blockStarts("<p>" + probe + "</p><div>long text between the copies</div><p>" + probe, p, 10).size());
        T.eq("describe untested", "untested", Markers.describe(null));
        T.eq("describe none", "none", Markers.describe(Set.of()));

        // ---- document kind
        T.eq("kind html", Sinks.Kind.HTML, Sinks.kind("text/html; charset=utf-8", null, "/wall", "<html>"));
        T.eq("kind csv by type", Sinks.Kind.CSV, Sinks.kind("text/csv", null, "/export", "a,b"));
        T.eq("kind csv by disposition", Sinks.Kind.CSV, Sinks.kind("application/octet-stream", "attachment; filename=\"users.csv\"", "/dl", "a,b"));
        T.eq("kind csv by extension", Sinks.Kind.CSV, Sinks.kind("", null, "/export.csv?x=1", "a,b"));
        T.eq("kind json", Sinks.Kind.JSON, Sinks.kind("application/json", null, "/api", "{}"));
        T.eq("kind json sniffed", Sinks.Kind.JSON, Sinks.kind("text/plain", null, "/api", "[{\"a\":1}]"));
        T.eq("kind script", Sinks.Kind.SCRIPT, Sinks.kind("application/javascript", null, "/a.js", "var a;"));
        T.eq("kind html sniffed", Sinks.Kind.HTML, Sinks.kind(null, null, "/x", "<!DOCTYPE html><html>"));
        T.eq("kind text", Sinks.Kind.TEXT, Sinks.kind("text/plain", null, "/x", "hello"));

        // ---- HTML / JS contexts
        T.eq("html text", Sinks.Ctx.HTML_TEXT, Sinks.htmlContext("<li>" + m, 4));
        String dq = "<input value=\"" + m + "\">";
        T.eq("double-quoted attribute", Sinks.Ctx.ATTR_DQ, Sinks.htmlContext(dq, dq.indexOf(m)));
        T.eq("attribute name", "value", Sinks.attributeName(dq, dq.indexOf(m)));
        String eqv = "<a href=\"=" + m + "\">";
        T.eq("attribute name when the value starts with =", "href", Sinks.attributeName(eqv, eqv.indexOf(m)));
        String sq = "<a title='" + m + "'>";
        T.eq("single-quoted attribute", Sinks.Ctx.ATTR_SQ, Sinks.htmlContext(sq, sq.indexOf(m)));
        String uq = "<td class=" + m + ">";
        T.eq("unquoted attribute", Sinks.Ctx.ATTR_UNQUOTED, Sinks.htmlContext(uq, uq.indexOf(m)));
        String js = "<script>var a = \"" + m + "\";</script>";
        T.eq("JS double-quoted string", Sinks.Ctx.SCRIPT_DQ, Sinks.htmlContext(js, js.indexOf(m)));
        String tpl = "<script>let t = `x " + m + "`;</script>";
        T.eq("JS template literal", Sinks.Ctx.SCRIPT_TPL, Sinks.htmlContext(tpl, tpl.indexOf(m)));
        String code = "<script>var n = " + m + ";</script>";
        T.eq("JS code", Sinks.Ctx.SCRIPT, Sinks.htmlContext(code, code.indexOf(m)));
        String cm = "<!-- by " + m + " -->";
        T.eq("HTML comment", Sinks.Ctx.COMMENT, Sinks.htmlContext(cm, cm.indexOf(m)));
        String st = "<style>.a{content:'" + m + "'}</style>";
        T.eq("style block", Sinks.Ctx.STYLE, Sinks.htmlContext(st, st.indexOf(m)));
        T.eq("closed script is HTML again", Sinks.Ctx.HTML_TEXT, Sinks.htmlContext("<script>x()</script><p>" + m, 24));
        T.eq("JS escaped quote stays in string", Sinks.Ctx.SCRIPT_DQ, Sinks.jsStringState("var a = \"x\\\" "));

        // ---- verdicts (analyze merges plain marker and probe)
        Sinks.Assessment raw = only(Sinks.analyze(Sinks.Kind.HTML, "<ul><li>" + probe + "</li></ul>", null, p));
        T.check("raw probe in HTML body: STORED XSS", raw != null && raw.verdict() == Sinks.Verdict.STORED_XSS && raw.verdict().finding);
        Sinks.Assessment enc = only(Sinks.analyze(Sinks.Kind.HTML, "<ul><li>" + esc(probe) + "</li></ul>", null, p));
        T.check("escaped probe in HTML body: neutralised, no finding", enc != null && enc.verdict() == Sinks.Verdict.NEUTRALISED && !enc.verdict().finding);
        Sinks.Assessment untested = only(Sinks.analyze(Sinks.Kind.HTML, "<li>" + m + "</li>", m, null));
        T.check("plain marker only: untested, no finding", untested != null && untested.verdict() == Sinks.Verdict.UNTESTED && untested.survived() == null);
        List<Sinks.Assessment> merged = Sinks.analyze(Sinks.Kind.HTML, "<li>" + m + "</li><li>" + probe + "</li>", m, p);
        T.check("marker and probe in the same context merge into the probe's verdict",
                merged.size() == 1 && merged.get(0).fromProbe() && merged.get(0).verdict() == Sinks.Verdict.STORED_XSS);
        String attrBody = "<td title=\"" + probe.replace("<", "&lt;").replace(">", "&gt;") + "\">";
        Sinks.Assessment attr = only(Sinks.analyze(Sinks.Kind.HTML, attrBody, null, p));
        T.check("attribute with raw quote: STORED XSS even when < > are encoded", attr != null && attr.ctx() == Sinks.Ctx.ATTR_DQ && attr.verdict() == Sinks.Verdict.STORED_XSS);
        String hrefBody = "<a href=\"" + esc(probe) + "\">";
        Sinks.Assessment href = only(Sinks.analyze(Sinks.Kind.HTML, hrefBody, null, p));
        T.check("encoded href: possible XSS (javascript: URL), medium", href != null && href.verdict() == Sinks.Verdict.POSSIBLE_XSS && "Medium".equals(href.severity()));
        String jsBody = "<script>var c = \"" + probe.replace("\"", "\\\"").replace("<", "\\u003c") + "\";</script>";
        Sinks.Assessment jsA = Sinks.analyze(Sinks.Kind.HTML, jsBody, null, p).get(0);
        T.check("JS string with escaped quote and \\: not breakable via quote", jsA.ctx() == Sinks.Ctx.SCRIPT_DQ);
        Sinks.Assessment json = only(Sinks.analyze(Sinks.Kind.JSON, "[{\"text\":\"" + probe.replace("\"", "\\\"") + "\"}]", null, p));
        T.check("JSON sink is listed, never a finding", json != null && json.ctx() == Sinks.Ctx.JSON && !json.verdict().finding);
        Sinks.Assessment text = only(Sinks.analyze(Sinks.Kind.TEXT, "log: " + probe, null, p));
        T.check("plain-text sink is never a finding", text != null && !text.verdict().finding);
        Sinks.Assessment hdr = Sinks.header("X-Last", "by " + m, m, false);
        T.check("header sink: context and name", hdr.ctx() == Sinks.Ctx.HEADER && "X-Last".equals(hdr.detail()) && !hdr.verdict().finding);

        // ---- CSV
        T.eq("delimiter comma", ',', Sinks.delimiter("a,b,c\n1,2,3"));
        T.eq("delimiter semicolon", ';', Sinks.delimiter("a;b;c\n1;2;3"));
        T.eq("delimiter tab", '\t', Sinks.delimiter("a\tb\n1\t2"));
        String csvProbe = "\"" + probe.replace("\"", "\"\"") + "\"";
        String csv = "id,display_name,email\r\n1," + csvProbe + ",bob@example.com\r\n";
        Sinks.CsvCell cell = Sinks.csvCell(csv, csv.indexOf(p));
        T.eq("csv cell row", 1, cell.row());
        T.eq("csv cell column", 1, cell.column());
        T.eq("csv cell header", "display_name", cell.header());
        T.eq("csv cell unquoted content", probe, cell.content());
        T.eq("csv marker offset after the =", 1, cell.offsetInContent());
        Sinks.Assessment csvA = only(Sinks.analyze(Sinks.Kind.CSV, csv, null, p));
        T.check("CSV cell starting with =: CSV INJECTION", csvA != null && csvA.verdict() == Sinks.Verdict.CSV_INJECTION && csvA.detail().contains("display_name"));
        String safeCsv = "id,display_name,email\r\n1,\"'" + probe.replace("\"", "\"\"") + "\",bob@example.com\r\n";
        Sinks.Assessment safeA = only(Sinks.analyze(Sinks.Kind.CSV, safeCsv, null, p));
        T.check("CSV cell prefixed with ': neutralised", safeA != null && safeA.verdict() == Sinks.Verdict.NEUTRALISED);
        String stripped = "id,name\r\n1," + p + "x\r\n";
        Sinks.Assessment strA = only(Sinks.analyze(Sinks.Kind.CSV, stripped, null, p));
        T.check("CSV with the leading = removed: neutralised", strA != null && strA.verdict() == Sinks.Verdict.NEUTRALISED);
        String inside = "id,name\r\n1,Hello " + probe + "\r\n";
        Sinks.Assessment inA = only(Sinks.analyze(Sinks.Kind.CSV, inside, null, p));
        T.check("CSV value not at the cell start: benign", inA != null && inA.verdict() == Sinks.Verdict.BENIGN);
        Sinks.Assessment plainCsv = only(Sinks.analyze(Sinks.Kind.CSV, "id,name\r\n1," + m + "\r\n", m, null));
        T.check("CSV plain marker at the cell start: untested", plainCsv != null && plainCsv.verdict() == Sinks.Verdict.UNTESTED);
        String multi = "a,b\r\n\"x,\r\ny\"," + m + "\r\n";
        T.eq("csv: quoted cell with comma and newline does not shift the column", 1, Sinks.csvCell(multi, multi.indexOf(m)).column());

        // ---- viewer
        T.eq("viewer same session", "same session", Sinks.viewer("abc", "abc", "/wall"));
        T.eq("viewer other session", "other session", Sinks.viewer("abc", "def", "/wall"));
        T.eq("viewer anonymous", "no credentials", Sinks.viewer("abc", "", "/wall"));
        T.eq("viewer admin page", "other session · admin page", Sinks.viewer("abc", "def", "/admin/comments"));
        T.check("admin regex is path-segment based", !Sinks.viewer("a", "a", "/badminton").contains("admin"));

        // ---- skip list
        T.check("skip list matches csrf token", InputTrailExtension.compileSkip(InputTrailExtension.DEFAULT_SKIP).matcher("csrf_token").find());
        T.check("skip list does not match comment", !InputTrailExtension.compileSkip(InputTrailExtension.DEFAULT_SKIP).matcher("comment").find());
        T.check("blank skip list = none", InputTrailExtension.compileSkip("  ") == null);
        T.check("invalid skip regex falls back to default", InputTrailExtension.compileSkip("(").matcher("password").find());

        // ---- trail
        Trail t = new Trail();
        T.check("new trail is empty", t.isEmpty());
        Trail.Seed s = t.add(m, "POST", "http://h.example:8080/comment", "text", "BODY", "fp1");
        t.setProbe(s, p);
        T.check("lookup plain marker", t.lookup(m) != null && !t.lookup(m).probe() && t.lookup(m).seed() == s);
        T.check("lookup probe marker", t.lookup(p) != null && t.lookup(p).probe());
        T.check("unknown token not found", t.lookup("itrzzzzzzz") == null);
        T.eq("origin", "http://h.example:8080", s.origin());
        T.check("first sink recorded", t.addSink(s, "k1", "STORED XSS · GET /wall"));
        T.check("same sink de-duplicated", !t.addSink(s, "k1", "STORED XSS · GET /wall"));
        Trail r = Trail.fromJson(t.toJson());
        T.eq("round trip: one seed", 1, r.size());
        T.check("round trip: markers still resolve", r.lookup(m) != null && r.lookup(p) != null && r.lookup(p).probe());
        T.eq("round trip: sink label", List.of("STORED XSS · GET /wall"), r.sinkLabels(r.lookup(m).seed()));
        T.check("round trip: sink de-dup survives", !r.addSink(r.lookup(m).seed(), "k1", "x"));
        Trail live = new Trail();
        live.restoreFrom(r);
        Trail.Seed next = live.add(Markers.marker(), "POST", "http://h/x", "a", "BODY", "");
        T.check("restored ids continue after the restored ones", next.id > s.id);
        T.check("garbage JSON gives an empty trail", Trail.fromJson("not json").isEmpty());
        Trail big = new Trail();
        for (int i = 0; i < Trail.MAX_SEEDS + 5; i++) big.add(Markers.marker(), "POST", "http://h/x", "a", "BODY", "");
        T.eq("trail is bounded", Trail.MAX_SEEDS, big.size());

        // ---- memory bounds (R7)
        Trail many = new Trail();
        int total = 0;
        for (int i = 0; i < 400; i++) {
            Trail.Seed sd = many.add(Markers.marker(), "POST", "http://h/x" + i, "a", "BODY", "");
            for (int k = 0; k < Trail.MAX_SINKS_PER_SEED + 10; k++) { many.addSink(sd, "k" + k, "label " + k); total++; }
        }
        T.check("sinks per seed are capped", many.sinkLabels(many.seeds().get(many.size() - 1)).size() == Trail.MAX_SINKS_PER_SEED);
        T.check("total sink entries are capped", total > Trail.MAX_SINKS_TOTAL && many.sinkCount() <= Trail.MAX_SINKS_TOTAL);
        T.check("the newest seed survives sink eviction", many.lookup(many.seeds().get(many.size() - 1).marker) != null && many.size() < 400);
        Trail.Seed longSeed = many.seeds().get(many.size() - 1);
        many.addSink(longSeed, "x".repeat(5000), "y".repeat(5000));
        List<String> ls = many.sinkLabels(longSeed);
        T.check("long sink labels are cut", ls.get(ls.size() - 1).length() <= Trail.MAX_TEXT + 1);
        many.clear();
        T.check("cleared trail holds no sinks or seeds", many.sinkCount() == 0 && many.isEmpty() && many.size() == 0);
        Trail reload = Trail.fromJson(t.toJson());
        T.eq("restored sink count", 1, reload.sinkCount());

        // ---- settings (R1, R3, R4)
        T.eq("descriptive extension name", "InputTrail – Stored Input & Second-Order Sink Mapper", InputTrailExtension.NAME);
        T.eq("tab keeps the short brand", "InputTrail", InputTrailExtension.TAB);
        InputTrailExtension.Settings def = InputTrailExtension.Settings.DEFAULTS;
        T.check("defaults: probe and auto-tracking off", !def.probe() && !def.autoTrack());
        T.check("defaults: skip list protects CSRF tokens and passwords", def.skipPattern().matcher("csrf_token").find() && def.skipPattern().matcher("password").find());
        T.check("valid skip regex has no error", InputTrailExtension.skipError(InputTrailExtension.DEFAULT_SKIP) == null);
        T.check("blank skip regex has no error", InputTrailExtension.skipError("  ") == null);
        T.check("invalid skip regex is reported", InputTrailExtension.skipError("token|(") != null);
        T.check("blank skip regex marks everything", InputTrailExtension.compileSkip("") == null);
        T.check("write methods", InputTrailExtension.isWrite("post") && InputTrailExtension.isWrite("PUT") && InputTrailExtension.isWrite("PATCH"));
        T.check("GET / DELETE are never seeded", !InputTrailExtension.isWrite("GET") && !InputTrailExtension.isWrite("DELETE") && !InputTrailExtension.isWrite(null));

        T.done();
    }
}
