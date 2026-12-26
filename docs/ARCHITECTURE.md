# Architecture

Findjector is one Rust binary built from a library crate (`crates/findjector`) and a test fixture crate (`crates/hostile-target`). The library is split into hardened infrastructure, discovery and analysis stages, and output.

## Pipeline

```text
target ─► scope ─► subdomains ─► live probe ─► ports ─► per-host jobs (parallel) ─┬─► intel ─► reports
                   CT, Wayback,  (redirects)   greetings, content engine          │   NVD + OSV
                   DNS records,                further   fingerprint + probes    │
                   CNAMEs, wordlist,           sites     WordPress extensions    │
                   permutations                          exposure + posture      │
                        ▲                                                         │
                        └──── names from pages, scripts, headers, redirects, ─────┘
                              certificates (up to `discovery_rounds` rounds)
                                                                   takeover checks (all records)
```

Discovery is iterative. After the first round of hosts is scanned, every in-scope host name those hosts referenced (links to other subdomains, absolute URLs in JavaScript, host names inside page text and headers such as CSP and CORS, redirect hops, TLS certificate names) is resolved, followed through its CNAME chain, permuted, probed and scanned. Rounds stop when no new names appear or the configured number of rounds is reached; `--max-hosts` caps the total, with the target and its `www` name first. Without subdomain discovery, one further round scans the in-scope host the target redirects to.

Each host job owns its fingerprint collector, so hosts run in parallel without shared mutable state. Finished hosts are written to the checkpoint file when `--resume` is used. The checkpoint is marked complete only after every report has been written. The first Ctrl-C stops new work and writes a partial report; a second Ctrl-C exits immediately.

## Port check

`ports::stage` runs once per discovery round, after the live probe and before the host jobs. It groups the new host names by address, so a server with many names is checked once, and leaves out addresses that are not the target's:

- addresses the address policy refuses,
- addresses of hosts whose response headers or cookies name a hosted edge, website builder or app platform (rules with `hosted = true`), and the published ranges of Cloudflare and Fastly,
- addresses that are only reached through a CNAME outside the target's registrable domain. Names that stand for a single machine, such as `*.compute.amazonaws.com`, are an exception.

A target given as an IP address is always checked. `ports::engine` opens plain TCP connections, paced per address by the same throttle type as HTTP requests and with at most 128 sockets open at once. A connection attempt lasts 2.5 seconds, which includes one retransmission by the kernel. When 20 or more ports are open, three random high ports are tried; if they accept too, only services that really answered are listed.

What happens on an open port depends on the habit of its usual service (`ports::list`):

| Habit | Behaviour |
| --- | --- |
| Greets first (SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC and others) | The greeting is read, for up to 8 seconds; on ports 465, 990, 993 and 995 after a TLS handshake |
| Answers a question (Redis, Memcached, ZooKeeper, PostgreSQL, MongoDB, SQL Server, AMQP, Remote Desktop, SMB) | One fixed request that needs no login, then the reply is read |
| Web, or a port without an entry | A short wait for a greeting, then `discovery::probe` tries HTTP and HTTPS |
| Quiet (DNS, LDAP, Oracle, Kafka and others) | Only a short wait for a greeting |

`ports::greeting` and `ports::question` are pure parsers. They name a service by the bytes it sent, so SSH on port 443 is reported as SSH, and a port whose service stays silent is marked as not confirmed. A silent port that is not a website is asked the fixed questions of `ports::question` one after another, at most 64 such ports per address. Printer and industrial control ports are never written to, even when `--ports` names them.

Sites found on other ports are compared with the sites already known at the same address (title, structure, server header). Only new ones are admitted: the HTTP client gets a wider scope that contains exactly these host and port pairs.

## Modules

| Module | Responsibility |
| --- | --- |
| `cli`, `main` | Commands, flags, exit codes, Ctrl-C handling |
| `cancel` | Shared cancellation signal; interrupts throttle waits, HTTP requests and intel downloads |
| `config` | Config file, environment, bounded settings, scan plan |
| `scope` | Target parsing, domain-tree scope, address classification and policy |
| `net` | HTTP client (scope and address checks on every request and redirect, caps, retries, throttling), DNS resolver, body decoding, TLS for service greetings |
| `posture` | Header, cookie, CORS and plain-HTTP login checks, TLS certificate summary, favicon hash |
| `net::cert` | Bounded DER reader for the peer certificate: names, issuer, validity |
| `sanitize` | `SafeText`, terminal escape stripping, secret masking, URL redaction, Markdown escaping |
| `markup` | Streaming HTML analysis: title, generator tags, links, base URL, tag-structure hash, entity decoding |
| `fsio` | Atomic owner-only writes, private directories, bounded reads, ownership hand-back under sudo |
| `discovery::subdomain` | crt.sh, CertSpotter, Wayback Machine, DNS record names, CNAME expansion, wordlist, permutations, per-zone brute force, wildcard detection per zone |
| `discovery::probe` | Live origin detection |
| `ports` | Port check: port list, connections, greeting parsers, edge recognition, sites on other ports |
| `discovery::content` | Unified crawl and wordlist engine with per-directory calibration |
| `discovery::soft404` | Response shapes and baseline judgement |
| `discovery::robots`, `sitemap`, `javascript` | Bounded parsers that feed the content engine |
| `fingerprint` | Rule engine, version reconciliation, confidence, version probes |
| `fingerprint::rules` | Rule file schema, validation and compilation (built-in and external) |
| `fingerprint::wordpress` | Plugin and theme enumeration, versions from readme and stylesheet metadata |
| `exposure` | Content-verified exposure checks |
| `takeover` | Dangling CNAME and unclaimed-resource detection |
| `intel` | Cache, update, version comparison, CPE parsing, NVD matching, OSV advisories and CVSS 3.x scoring, WPVulnerability records, KEV, EPSS, Exploit-DB, end-of-life |
| `intel::distro`, `intel::deb` | Debian and Ubuntu package records, banner recognition, package version ordering |
| `intel::redhat`, `intel::rpm` | Red Hat package records and their use for rebuilds, RPM version ordering |
| `session` | Logged-in session: input, where it may be sent, hiding its values, the crawl behind the login |
| `recheck` | Matching an earlier report against current data without contacting the target |
| `report` | Model (schema 3), JSON, Markdown, HTML, SARIF, CSV, diff, terminal tables |
| `output`, `terminal` | Live status line and stage log on standard error, width-aware Unicode tables, colour handling |
| `state` | Checkpoints for `--resume` |
| `messages` | Every user-facing string; `messages::report` holds report labels |

## Behind the login

`session::pass` runs inside a host job, after the content engine has finished without the session, and only on origins the session belongs to.

1. **Proof.** The start page and up to 19 known pages (refused ones first) are requested with and without the session. The first page that differs, and stays the same when it is requested again without it, proves that the session works. Without such a page the pass ends and the report says so.
2. **Crawl.** The content engine runs a second time with a client that carries the session, with the known pages as seeds and without a wordlist. Files such as scripts and images that are already known are not requested again. Pages behind one script are told apart by route parameters such as `page`, `tab` or `action`.
3. **Comparison.** Every page that differs from the first run is kept with the status it had without the session. Pages the first run did not know are requested once without it, at most 500 per host. A page counts as open without the login only when it was found through a page that needs the login and was not known before.
4. **End check.** The proof page is requested once more, to notice a session that ended during the scan.

`session::guard` decides which addresses are left out. The HTTP client asks it as well before every request that would carry the session, and before every redirect, so a mistake elsewhere cannot send one. `session::secrets` finds the values of the session in every usual spelling (percent, JSON and HTML encoding, also mixed) and replaces them in the headers and the body before any other code sees the response.

## Content engine

The engine keeps one queue for everything it fetches. Seeds, crawled links, redirects, `robots.txt` entries, sitemap URLs and endpoints extracted from JavaScript are treated as discovered. Wordlist and learned words are treated as guesses.

Before a directory is brute forced it is calibrated: two random names, a random sub-directory, random names with common and learned extensions, and random hidden names. Their responses become the directory's baseline. A guess is kept only when its status or structure differs from the baseline. When a run of guesses starts to look identical, the directory is recalibrated and earlier guesses that now match the baseline are removed.

Responses with 429 or 503 are never used as a baseline. A throttled fetch is retried once and then counted as failed. The host is abandoned after 15 consecutive connection failures or 60 consecutive throttled answers.

`/robots.txt` and `/sitemap.xml` are requested on every origin but only kept when their content is a real robots file or sitemap. Fingerprint body rules ignore text that merely echoes the requested path, and URL rules only run on responses the engine has confirmed as real content.

Traps are cut off by path length, repeating segments, numeric sibling limits and query-shape limits, and the memory spent on tracking them is bounded. Budgets cap requests, time, directories and URLs per host.

## Fingerprinting

Rules come from TOML files embedded in the binary (`crates/findjector/rules`) and from optional external files. Each rule names a product, a signal kind and a linear-time regular expression with an optional version group. Header rules are indexed by header name and greeting rules by service. Body, script, URL, cookie, meta and JavaScript rules are prefiltered with a `RegexSet`, so each response is scanned once per kind.

Versions from all signals are reconciled. A shorter version that is a prefix of a longer one supports it. Incompatible versions mark the result as conflicting, except for JavaScript libraries: a page can load several copies, so each version becomes its own entry. Confidence depends on exactness, on the number of independent signal sources and on distribution markers.

## Intel

`findjector update` stores feeds under the cache directory (`~/.cache/findjector` by default) with owner-only permissions:

| Source | File | Warns when older than |
| --- | --- | --- |
| NVD (per `vendor:product`, tracked per file) | `nvd/<vendor>__<product>.json` | 14 days |
| CISA KEV | `kev/catalog.json` | 7 days |
| EPSS | `epss/scores.csv.gz` | 7 days |
| Exploit-DB | `exploitdb/files_exploits.csv` | 30 days |
| endoflife.date (tracked per file) | `eol/<slug>.json` | 30 days |
| OSV (per `ecosystem:package`, tracked per file) | `osv/<ecosystem>__<package>.json` | 7 days |
| WPVulnerability (per plugin or theme, tracked per file) | `wpvulnerability/<kind>__<slug>.json` | 7 days |
| Debian, Ubuntu and Red Hat packages (tracked per file) | `distribution/<family>__<package>.json` | 7 days |

`findjector update` and online scans download data again when it is older than 20 hours. A scan limits this to the feeds and to the products it detected with a usable version. When NVD does not answer, the cached records are kept, the remaining cached products are not retried and the report carries a warning. The last column is the age at which a report warns that findings may be incomplete, which happens with `--offline` or when a source stays unreachable.

NVD is queried with `virtualMatchString=cpe:2.3:a:<vendor>:<product>`. Matching walks every configuration. A record matches only if a vulnerable CPE entry for the same vendor and product either lists the exact version (and any range given with it) or has at least one range bound that contains it; entries with no bounds are skipped. Each configuration is then evaluated with its node and configuration operators as three-valued logic: entries for the detected product are true or false, entries for other products are unknown and become conditions, and negated nodes turn their conditions into "not" conditions. A configuration that evaluates to false is dropped, and an unconditional configuration is preferred over a conditional one.

OSV is queried with `POST /v1/query` for the whole package (all pages), on the intel client only; the client used for targets refuses to send anything but `GET`. An advisory matches when the package's affected entry for the same ecosystem lists the exact version or a `SEMVER`/`ECOSYSTEM` range contains it (`introduced`, `fixed` and `last_affected` events, several branches per range). A range with an event that cannot be parsed is ignored rather than guessed. Advisories already reported through NVD under the same CVE are not repeated, and CVSS 3.x vectors are scored with the specification's formula.

WPVulnerability is queried with `GET /plugin/<slug>/` or `GET /theme/<slug>/`, only during online scans and only for extensions found with a version, so `findjector update` never contacts it. The slug of every such extension is sent to that service; use `--offline` or a mirror when the name of a private plugin must not leave your network. A response is stored only when it names the requested slug. The service answers unknown slugs with an empty record; Findjector treats those as not checked. A record matches when the version satisfies all of its bounds, and records without a usable bound are counted in the assessment instead of matched. Records without a CVE that share the same range are merged into one finding. Most records name only the fixed version. When the title of an advisory gives a first affected version and the detected one is older, the finding stays and carries a caveat.

Debian and Ubuntu package records come from OSV, which mirrors the Debian security tracker and the Ubuntu CVE tracker. They are downloaded only during online scans, for packages a banner names (`Apache/2.4.52 (Ubuntu)`, `PHP/8.1.2-1ubuntu2.14`), and stored in a reduced form: the versions of each release and, per CVE, the version that fixes it. The records only judge CVEs that NVD or OSV matched; they never add findings.

- **Release.** An exact package version is looked up in the records. Otherwise a version belongs to an Ubuntu release when it is the newest one that release ships, and to a Debian release when it is the version the release started with or one published for it (`~deb12u1`). A version can belong to several releases, and every one of them is judged. Versions no release ships, and third-party packages such as those from `deb.sury.org`, are not judged.
- **Fix.** With an exact package version, the comparison with the fixed version decides, using the ordering of `dpkg`. Without one, a fix in a newer upstream version is missing, a fix in an older one is included, and a fix in the same upstream version is possibly installed.
- **Not affected.** A record that lists other releases but not this one means that this release is not affected, as long as the release was still tracked when the CVE was published. Security advisories (USN, DSA, DLA) are used as a cross-check: when an advisory ships a fixed version for a release that no CVE record of that release explains, the CVEs it names stay undetermined instead of being ruled out. Records that cannot be read are never taken as "not affected". A CVE with no record at all is only marked as not listed. Debian releases in long-term support are judged by their advisories alone.

Red Hat package records join two sources: Red Hat's security data API, which states for each CVE whether a release is affected, and the Red Hat advisories in OSV, which name the exact package of each fix. They are used for Red Hat Enterprise Linux and for CentOS, Rocky Linux, AlmaLinux and CentOS Stream, which build the same sources. Only the version banner of Apache names these systems (`Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16`), so only software in that banner is judged.

- **Release.** The Apache version names the major release, because each one ships its own versions. The version of the software must also be one that this release ships, in the package or in one of its module streams. A PHP 7.4 on a system whose Apache comes from release 7 is third-party software and is not judged.
- **Fix.** The banner has no package release. When Red Hat fixed a CVE only in older upstream versions, the detected one was built later and contains the fix; this is applied to Apache and OpenSSL, and for other software, which may come from another repository, the fix stays possible. A fix in the same upstream version is possibly installed, and one in a newer version is missing. An advisory counts for a package only when the security data API confirms that the fix is in that package. An advisory for a module that carries an older build of the package is left out, because its fix is in another package of the module.
- **Not affected.** Red Hat states this for the newest version of a release. An older version of a release that moved to a newer one stays undetermined.
- **Extended support.** Fixes for extended update or life-cycle support do not reach rebuilds. When there is no other fix, the CVE counts as unpatched there.

A CVE is ruled out only when every possible release is fixed or not affected. Ruled-out CVEs stay in the report with the reason. A recheck without access to the records keeps the earlier verdicts.

A plugin version comes from the `Stable tag` in its readme, or from the newest changelog entry when that is newer or the tag is missing. A theme version comes from the header of `style.css`.

## Design choices

- `lol_html` is used for HTML parsing because it streams with a fixed memory budget.
- rustls is the only TLS stack. Certificate verification is on unless `--insecure` is given for the target; intel sources always verify.
- Progress goes to standard error, summaries to standard output, and reports only to files.
- On an interactive terminal, progress is one animated status line that is redrawn in place; finished stages and hosts are printed above it. Every cell in the terminal tables passes through the same escape filter as other terminal output.
- No subprocesses, no plugins with code, no network access beyond the target scope and the fixed intel sources.

## Defaults

| Setting | Default | Hard limit |
| --- | --- | --- |
| Requests per second per host | 10 | 1000 |
| Concurrent connections per host | 4 | 64 |
| Hosts in parallel | 2 | 16 |
| Requests per host (content) | 2000 | 1,000,000 |
| Minutes per host | 10 | 1440 |
| Response body | 2 MiB raw, 4 MiB decoded | |
| Response headers | 100 headers, 64 KiB | |
| Redirects | 5 | |
