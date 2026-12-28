# Changelog

## 0.7.2 (2026-12-28)

### Security
- More secrets on scanned pages are masked in reports: signed links such as `X-Amz-Signature`, session identifiers in the path, names with a prefix or suffix such as `DB_PASSWORD` or `password_reset`, JSON and quoted values with spaces, passwords inside addresses such as `mysql://user:password@host`, and tokens at the point where a long text is cut. Reports written by earlier versions can hold such values in clear.
- A masked value shows at most a quarter of its characters. Short passwords used to be shown almost completely.
- Scans with a session no longer open links with accented or non-Latin action words, such as `/çıkış`, `/déconnexion` or `/löschen`, or with a number behind the word, such as `/logout2`. More action words in Turkish, German, French, Spanish, Portuguese and Italian are known.
- Every address in the local NAT64 range `64:ff9b:1::/48` counts as private, and as cloud metadata when it holds such an address in any position. Some of them counted as public.
- Web and email addresses in page titles and other text no longer become links in the Markdown report.

### Changed
- `--max-minutes` also limits the version and exposure checks that follow content discovery. A very slow server could keep them busy for more than ten minutes. The report says when they were cut short.
- The terminal width is read directly instead of running `stty`, so Findjector starts no other program.

### Fixed
- CVE summaries are no longer masked when they contain words such as `password:`.
- CPE names in the Markdown report no longer show backslashes.

## 0.7.1 (2026-12-26)

### Fixed
- A report path that cannot be written stops `scan` and `recheck` before any request is made, instead of losing the report after the whole run.
- A report path that is not a regular file is refused. Run as root, `--json /dev/null` used to replace the device with a file.
- Two outputs, or an output and `--jsonl` or `--resume`, can no longer name the same file, where one silently overwrote the other.
- A target that is refused before the scan starts no longer prints an overview of zeros or repeats its error.
- With `--targets-file`, the error names the refused target. A user name and password in it are not shown.

## 0.7.0 (2026-12-26)

### Added
- Package records for Red Hat Enterprise Linux, CentOS, Rocky Linux and AlmaLinux. When Apache names one of them in its version banner, the CVEs of Apache, OpenSSL and the modules in the same banner are checked against Red Hat's own statements: CVEs that the package does not have are ruled out and listed with the reason, and every other CVE says whether the fix is missing, possibly installed or not released.
- The release is recognised from the Apache version, so a PHP or OpenSSL version that this release never shipped is not judged.
- Fixes that Red Hat sells only with extended support are marked. For CentOS, Rocky Linux and AlmaLinux, which do not get them, such a CVE counts as unpatched.
- `rpm_package` in fingerprint rules and `sources.redhat` in the configuration file.

### Changed
- A technology keeps up to 1,000 matching CVEs instead of 200. Old PHP versions have more than 200, and the ones that were cut off looked new in a later recheck.

### Fixed
- `findjector recheck` with incomplete data could bring back CVEs that the package records had ruled out.

## 0.6.0 (2026-12-26)

### Added
- Scanning behind a login. `--cookie` and `--header` take the cookies or a header of a logged-in session, directly or from a file with `@FILE`. After the normal scan, Findjector crawls the target's own site again with the session, without a wordlist, and marks each page as `login only`, `differs` or `open`. `--session-host` adds a host that gets the session too.
- The session is sent only to the target's own site, its values are replaced in every response before anything is analysed or written, and links that could sign out, start a new session, delete or change something are left out and counted.
- A posture finding for pages that are linked only behind the login but open without it.
- Exact versions of installed WordPress plugins, read from the plugin list when the session can open the dashboard.
- `access` for content records and `settings.session` in the JSON report, and a "Behind the login" table.
- Notes when the session makes no difference, was never sent or ended during the scan.

### Changed
- `--resume` refuses a saved scan that used a session when the new one does not, and the other way round.

### Fixed
- A guessed address that only redirects no longer counts as a sign of a technology, for example `/index.jsp` for Java.
- Single angle quotation marks in page titles were shown as character references.

## 0.5.0 (2026-12-25)

### Added
- Port check. Every scan connects to about 110 common TCP ports on the target's addresses, without root and without other tools. A service is named by what it answers, also on an unusual port. `--ports` takes another list or `all` for every port, `--port-rate` sets the pace, `--no-ports` skips the check, and `--profile deep` adds every port up to 1024.
- Versions of OpenSSH, Dropbear, vsftpd, ProFTPD, FileZilla Server, Exim, Sendmail, Cyrus IMAP, MySQL, MariaDB, Percona Server, Redis, Valkey, Memcached, MongoDB, RabbitMQ, ActiveMQ and ZooKeeper are read from their greetings and matched against CVEs. SSH and MySQL greetings on Debian and Ubuntu name the exact package, so CVEs that the installed package already fixes are ruled out.
- Websites on other ports are scanned like the rest. A port that shows the same site as another one is named but not scanned twice.
- Posture findings for services that answer without a login (Redis, Memcached, VNC, ZooKeeper), for databases, Remote Desktop, SMB, VNC and Telnet reachable from the network, and for SSH servers that still offer protocol 1.
- Exposure checks for Docker, Elasticsearch, Kubernetes node, Jupyter, CouchDB, Consul, Solr and Prometheus APIs that answer without a login.
- `ports` in the JSON report, an "Open ports" table, `port` and `address` rows in CSV, `ports` events in JSON Lines, and opened or closed ports in `findjector diff`.
- `greeting` rules, several names in `source_package` and `hosted` in fingerprint rules.

### Changed
- Addresses that belong to a CDN, a website builder or an app platform, or that are only reached through an alias of another party's name, are not port checked, and the report says why.
- `findjector diff --fail-on-new` counts newly opened ports.
- A CVE that NVD lists only together with another operating system is ruled out when the banner names Debian or Ubuntu.
- Findings on a site with its own port show that port next to the host name.

### Fixed
- Certificate errors were reported as connection errors and tried a second time.

## 0.4.0 (2026-12-25)

### Added
- Debian and Ubuntu package records. When a banner names one of them, CVEs that its package does not have are ruled out and listed with the reason, and every other CVE says whether the fix is missing, possibly installed, not released yet, or not listed by the distribution. A banner with the full package version, such as `PHP/8.1.2-1ubuntu2.14`, gives an exact answer.
- `package` for technologies, `package_fix` for findings and `ruled_out_cves` in the JSON report, and a "Distro fix" column in the vulnerability table.
- `source_package` in fingerprint rules.
- `findjector recheck` accepts several reports, and `--in-place` updates them so that each change is reported once.
- `examples/github-actions/recheck.yml`, a workflow that rechecks your reports every day.

### Changed
- CVEs a distribution does not list for its package are sorted last, have the SARIF level `note` and count as `low` for `--fail-on`.
- Narrow terminals hide less important columns, and say which, instead of cutting CVE numbers.

### Fixed
- The versions on nginx and Tomcat error pages were missed when the page also names the distribution, as on Debian and Ubuntu.
- The HTML report cut CVE descriptions and certificate name lists after 400 characters.

## 0.3.0 (2026-12-25)

### Added
- `findjector recheck report.json` matches the versions in an earlier JSON report against current vulnerability data. It sends nothing to the target. It lists CVEs that are new, CVEs added to CISA KEV since the scan, CVEs that no longer match and products that reached end of life, and can write every report format. With `--fail-on-new` it exits with code `3` when a CVE is new or newly listed in KEV.
- `rechecked_at` in the JSON report.
- `findjector diff` lists CVEs that were added to CISA KEV between two reports, and `--fail-on-new` counts them.

### Changed
- When a site loads several versions of the same JavaScript library, each version is reported and matched on its own. Before, they counted as conflicting and none was checked.
- A path given in the target (`https://example.com/shop/`) is where the crawl starts.
- With `--no-subdomains`, an in-scope host the target redirects to is scanned as well.
- The target and its `www` name are scanned first, so `--max-hosts` can no longer leave them out.
- `--max-requests` also raises the number of URLs kept per host; long wordlists used to stop at 5,000.
- WordPress plugins and themes are also found when WordPress is installed in a subdirectory, the limit is 100 instead of 30 per host, and the report says when it is reached.
- When only part of the vulnerability data for a product is cached, the report says so.
- A WordPress finding carries a caveat when an advisory names a later first affected version than the detected one, because the database often gives only the fixed version.
- A finding carries a caveat when NVD lists it only for one build of the product, such as Windows or LTS.
- Scans read the vulnerability data once instead of twice.
- Updated `rustls`, `tokio` and `psl`.

### Fixed
- `--output-dir` and the cache directory no longer lose their permissions when they are shared directories such as `/tmp`.
- IPv6 literal targets were probed with an invalid URL.
- Wildcard zones that answer with rotating addresses no longer fill the report with guessed names.
- Gzip bodies cut by the size limit or sent as a partial response are read instead of dropped, which hid some exposed dumps.
- Reports for long target names no longer overwrite each other.
- A shortened targets file is reported instead of being silently cut.
- An overloaded server's longer `Retry-After` is no longer replaced by a shorter one.
- Intel files dated in the future are downloaded again instead of being treated as fresh.

### Security
- More cloud metadata addresses are refused (AWS EKS, Azure, Google Cloud, Oracle Cloud and Scaleway), and only globally routable IPv6 addresses count as public.
- Memory used on sites built to trap crawlers is bounded.

## 0.2.0 (2026-12-25)

### Added
- WordPress plugins and themes are matched against vulnerability records. Scans download the records for each detected extension from [WPVulnerability](https://www.wpvulnerability.com/), a free public database that needs no API key, and add CISA KEV, EPSS and Exploit-DB data as for other software. Issues without a CVE are listed once with a `WPV-` identifier, extensions removed from the WordPress.org directory are marked, and extensions the database does not know stay "not checked".
- `sources.wpvulnerability` in the configuration file sets a mirror for this data.
- `cves_checked` in the JSON report tells whether a technology was matched against CVE data.

### Changed
- WordPress extensions are named by their slug, for example `WordPress plugin contact-form-7`. Comparing with an older report lists them once as removed and added.

### Fixed
- Plugin versions no longer rely on the `Stable tag` line alone, which many plugins leave outdated: the newest changelog entry in the readme corrects it. `README.txt` is tried when `readme.txt` does not exist, and versions with one or more than four components are recognised.

## 0.1.1 (2026-12-23)

### Fixed
- The vulnerability table in the terminal summary and both CVE tables in the HTML report now follow the documented order: CISA KEV, then EPSS, then CVSS. EPSS was ignored in the summary table, and the detailed HTML table was grouped by technology.
- Overview counts for technologies, versions, CVEs, CISA KEV entries, public exploits and end-of-life products count the same release once when it runs on several hosts, so they match the tables below them.
- Resolved addresses are reused for new connections for 60 seconds. Targets defined in `/etc/hosts` caused a DNS query for every connection, and a slow or silent DNS server could stall the scan.
- SARIF rules for advisories without a CVE link to osv.dev instead of a missing NVD page, and findings without a CVSS score no longer report a score of 0.0.
- The progress line for intel downloads names each source separately instead of counting OSV packages as NVD products.
- A scan on a machine that never ran `findjector update` matched CVEs without CISA KEV, EPSS and Exploit-DB data. The scan now downloads them.
- The technology table shows "not checked" instead of 0 CVEs for software that was not matched against CVE data, such as WordPress plugins and themes or products without a usable version.
- Failed intel downloads during a scan are shown as warnings instead of being recorded only in the report, and stale-data warnings consider only the data the scan used.

### Changed
- Intel data is refreshed daily. `findjector update` used to skip data up to 7, 14 or 30 days old; it now downloads everything older than 20 hours, so a daily job never skips a day. Scans refresh CISA KEV, EPSS, Exploit-DB and the NVD, OSV and lifecycle records of the software they detect under the same rule, and fall back to the cached copy when a source does not answer.

## 0.1.0 (2026-12-12)

First release of the Rust rewrite, dual-licensed under MIT or Apache-2.0.

### Discovery
- Subdomains from crt.sh, CertSpotter, the Wayback Machine, DNS records (NS, MX, SOA, SPF, DMARC, SRV) and CNAME chains, plus wordlist brute force, permutations of confirmed names and brute force under confirmed sub-zones, with wildcard detection per zone.
- Iterative discovery: host names referenced by scanned pages, scripts, headers, redirects and TLS certificates are resolved and scanned in further rounds.
- Live origin probing over HTTPS and HTTP with in-scope redirect tracking.
- One content engine for crawling (including commented-out links and `Link`, `Content-Location` and `Refresh` headers), `robots.txt`, sitemaps, archived URLs, JavaScript endpoints and wordlist brute force, with per-directory soft-404 calibration, drift recalibration and crawler-trap limits.

### Analysis
- Rule-based fingerprinting for 109 products, including CDNs and WAFs, with version reconciliation and confidence levels; banners that list several components (web server, language, modules) report each one.
- Targeted version probes and WordPress plugin and theme enumeration.
- Exact-version CVE matching against NVD and OSV with CISA KEV, EPSS, Exploit-DB references and endoflife.date lifecycle data.
- Passive posture checks: HSTS, Content-Security-Policy, framing, `nosniff`, CORS, cookie attributes, version disclosure, password forms over HTTP, TLS certificate expiry and names, favicon hash.
- Content-verified exposure checks (repositories, environment files, backups, dumps, keys, diagnostics pages, directory listings).
- Subdomain takeover candidates for dangling CNAMEs and unclaimed-resource pages.
- JavaScript analysis: endpoints, published source maps and masked secrets.

### Output and workflow
- Terminal summary as tables: overview, subdomains with address, HTTP status, server and title, technologies with version, confidence, CVE count and lifecycle status, vulnerabilities, exposures, takeover candidates, security posture grouped across hosts, discovered paths per host and notable paths with how they were found. Tables fit the terminal width.
- Live progress on interactive terminals: an animated status line per stage with elapsed time, hosts in progress, a progress bar and the number of requests sent, and a completed line for every stage and host. Plain log lines when standard error is not a terminal or `TERM=dumb`.
- HTML report rendered like the terminal: monospace, black and white, the same box-drawn tables without row limits, colour only for status codes, severities and exploitation signals, and expandable per-host records drawn the same way.
- JSON, Markdown, HTML, SARIF and CSV reports.
- `findjector diff` to compare two scans, with `--fail-on-new` for CI.
- `--fail-on`, `--profile`, `--targets-file` and `--jsonl` for automation.
- Releases include a Homebrew formula and an AUR PKGBUILD with the release checksums.
- `--resume` checkpoints.
- External fingerprint rules with `--rules` and `findjector rules check`.
- `findjector update` with per-source and per-product selection, and on-demand intel during scans.

### Security
- Strict scope, address policy with DNS-rebinding protection, response and decompression caps, sanitised output, owner-only file permissions.
- Fuzz targets, a hostile test server and end-to-end acceptance tests.
- Release workflow with checksums, build provenance and an SBOM attested to the release archives; every GitHub Action pinned to a commit SHA; Rust toolchains installed with `rustup` instead of a third-party action; release builds use a pinned Rust toolchain.
- OpenSSF Scorecard runs on every push to `main` and weekly.
- Linux release binaries are statically linked against musl, so they run on any distribution regardless of its glibc version.
- Public suffix targets are refused unless `--allow-public-suffix` is given.
