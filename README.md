<div align="center">

# InputTrail

**Find where a stored input resurfaces in OTHER responses (pages, other users' views, APIs, CSV exports, headers) and prove stored XSS and CSV injection sinks.**

[![build](https://github.com/BegdeBekir/InputTrail/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/InputTrail/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/InputTrail?label=release&color=orange)](https://github.com/BegdeBekir/InputTrail/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

InputTrail answers a question that immediate-reflection tools cannot: **after a value is stored, where else
does it come back?** It writes a unique marker into an input you choose and then looks for that marker in **other**
responses: other pages, another user's or an administrator's view, JSON APIs, CSV / spreadsheet exports and response
headers. A marker in a response whose own request did not carry it is a **second-order sink**. Plain reflections in the
immediate response are deliberately ignored. Each sink is classified by **output context** and by **who sees it**, and
an optional **inert character probe** (no script, tag or event handler) proves whether the sink is a **stored XSS** or a
**CSV / formula injection**.

## Features

- **Second-order source → sink map**: each tracked input with every OTHER response where it resurfaces (other pages, admin views, JSON APIs, CSV exports, response headers), as a results table and a trail tree. Responses whose own request carries the marker (plain reflections) are never listed.
- **Output context at each sink**: HTML body, HTML attribute (double, single or unquoted, with the attribute name), JavaScript code / string / template literal, HTML comment, `<style>`, JSON value, CSV / spreadsheet cell (with the column name) and HTTP response header.
- **Who sees it**: the same session, another session (e.g. an administrator) or no credentials, with admin pages flagged.
- **Exploitability, proven with an inert probe** (opt-in): a second marker separated by single characters (`= < > " ' ` \ / ( ) { } $ ; -`), with no script, tag name or event handler. It shows which breakout characters survive at the sink and whether a value can start a spreadsheet cell with `=`.
- **Precise verdicts**: **STORED XSS**, **POSSIBLE STORED XSS** (e.g. inside `href`), **CSV INJECTION**; escaped or neutralised sinks are listed but never reported.
- **Burp scanner integration**: a passive scan check classifies sinks in captured traffic (never sends a request); an active scan check seeds markers into audited form submissions once per endpoint and re-checks the page they came from.
- **Finds sinks without extra clicks**: live matching on Proxy / Repeater traffic (also in Community), an automatic re-fetch of the Referer page, and an explicit **site-map re-check** that skips logout / delete-like URLs.
- Burp scanner issues for findings, with the marked request, the probe and the sink as evidence. HTML / Markdown report export. Tracked inputs and results are saved in the project; state in memory is size-capped.

## Compared with similar extensions

Reflected Parameters and Reflector list the parameters whose values are **reflected in the immediate response** to the same request. Burp Scanner's own stored-XSS checks test the insertion points it audits. InputTrail does not list immediate reflections at all; it maps what happens to a value **after it is stored**:

- It finds where an input **resurfaces in OTHER responses**: other pages, views of another session or an administrator, JSON APIs, CSV / spreadsheet exports and response headers, including responses you open minutes later while browsing.
- It classifies the **output context at each sink**, including CSV cells (with the column) and headers, and shows **who sees** the sink.
- It proves exploitability with an **inert probe**, without sending script, so it reports **stored XSS** and **CSV / formula injection** sinks, which neither an immediate-reflection list nor a per-request check can connect back to the input that wrote them.

## How it works

1. **Seed**: choose **InputTrail: track this input** on a request. InputTrail replays it once with a unique marker (`itr…`) in the chosen parameter, and once more with the probe if that is enabled.
2. **Discover**: later in-scope responses are searched for live markers (by the passive scan check, and by a light Proxy / Repeater watcher that hands responses containing the marker prefix to a worker). A marker in a response whose own request did not carry it is a second-order sink.
3. **Classify**: the context at the marker and the characters that survived decide the verdict.

| Verdict | Meaning |
|---|---|
| **STORED XSS** | The value is rendered on another page in an HTML / JS context and the characters needed to break out survive. |
| **POSSIBLE STORED XSS** | Rendered in a dangerous attribute (`href`, `src`, `on*`…) or an unquoted attribute without a full breakout. |
| **CSV INJECTION** | A value beginning with `=` starts a cell of a CSV / spreadsheet export unneutralised. |
| **SINK (characters untested)** | The value surfaces here; enable the probe to test it. |
| **SINK (encoded / neutralised)** | The value surfaces but is escaped / the formula trigger is neutralised. |
| **SINK (no breakout context)** | JSON, plain text or header sinks, listed for manual review. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`InputTrail.jar`** from the [latest release](https://github.com/BegdeBekir/InputTrail/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **InputTrail** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Right-click a request that submits a value (a comment, profile, ticket, upload metadata…) → **InputTrail: track this input** → one parameter or **track all parameters**. CSRF tokens and passwords are skipped by default.
2. To get a verdict rather than only a location, first tick **Send an inert character probe** in the InputTrail tab.
3. Browse the application through Burp, including as another user or an administrator, and open its exports. Or click **Re-check the site map now**, or right-click pages → **InputTrail: re-check this page for markers**.
4. With Burp Suite Professional, active scans of form submissions also seed markers (once per endpoint), and the passive scanner reports sinks it sees.
5. Read the **Sinks** tab: red rows are findings, yellow rows are untested sinks. The **Trail** tab shows each input with all its sinks, and the evidence tabs show the marked request, the probe and the sink response.

## Settings

- **Send an inert character probe** (off by default): one extra request per tracked input carrying `=` and single characters around a second marker; needed for STORED XSS / CSV INJECTION verdicts.
- **Automatically track in-scope Proxy form submissions** (off by default): each in-scope POST/PUT/PATCH endpoint is replayed once with markers, up to the **auto-track limit**.
- **Seed markers during active scans** (on; Burp Suite Professional): when you run an active scan, each audited POST/PUT/PATCH endpoint is tracked once, sharing the **auto-track limit**. Never GET or DELETE.
- **Re-fetch the Referer page after tracking**, **Only scan in-scope responses**, **Report findings as Burp issues**.
- **Never mark parameters matching**: regular expression of parameter names (CSRF tokens, passwords, OTPs…). An invalid expression is shown in red next to the field and the default list is used.
- **Delay between requests (ms)** and **site-map re-check limit (pages)**.

Failed requests and errors are counted in the tab and written to the extension's Errors output.

Scanner issues and the scan checks need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Stored/second-order reflection (possible stored XSS) (High / Medium): a tracked input is rendered on another page in an HTML or JavaScript context where its breakout characters survive.
CSV/formula injection sink (Medium): a tracked input starts a cell of a CSV / spreadsheet export and a leading `=` is not neutralised.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| InputTrail tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/InputTrail.jar`.

```bash
git clone https://github.com/BegdeBekir/InputTrail.git
cd InputTrail
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/InputTrail.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.inputtrail` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/InputTrail/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/inputtrail/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| **InputTrail** (this one) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
