# Changelog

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
