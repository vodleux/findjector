# Findjector

Findjector maps a web target's attack surface and tells you which parts are worth looking at first.

Give it a domain. It finds subdomains, live web origins and open ports, discovers content by crawling and by wordlist at the same time, identifies software and versions, and checks those versions against NVD, OSV, WPVulnerability, CISA KEV, EPSS, Exploit-DB and endoflife.date. It also reports the security posture it can see without extra probing: headers, cookies and the TLS certificate. The result is one report where every claim carries its evidence and a confidence level.

It is a single self-contained binary written in Rust, statically linked on Linux. It never runs exploits, never shells out to other tools, and treats every byte it receives from a target as hostile.

> Use Findjector only on systems you own or are explicitly authorised to test. The port check reaches the whole server, not only its website, so your authorisation has to cover the server; `--no-ports` leaves it out.

## What makes it different

- **Discovery that does not depend on wordlists.** Subdomains come from certificate transparency, the Wayback Machine, DNS records (NS, MX, SOA, SPF, DMARC, SRV), CNAME chains, TLS certificate names, and host names referenced by the pages, scripts, headers and redirects of hosts already found; newly found hosts are scanned in further rounds. Wordlists, permutations and per-zone brute force only add to that.
- **Crawl and brute force in one engine.** Links, commented-out links, `Link` and `Refresh` headers, `robots.txt`, sitemaps, archived URLs and endpoints found in JavaScript feed the same queue as the wordlist, and every newly found directory gets its own calibration.
- **Ports that name their software.** Every scan checks about 110 common TCP ports with plain connections, no root and no other tool. A service is named by what it answers, not by its port number, and the versions of SSH, mail, FTP, database and message servers are matched against CVEs like everything else. Websites found on other ports join the scan. Findjector never tries a login, and leaves out addresses that belong to a CDN or to another party.
- **Pages behind the login.** With the cookies or a header of a logged-in session, Findjector also crawls what only signed-in users see and says which pages need the login and which open without it. The session goes only to the target's own site, never appears in a report, and is not used for links that could sign out, delete or change something.
- **Per-directory soft-404 detection.** Each directory is probed with random names, and the responses are fingerprinted by structure (tag sequence, text shape, status, redirect target), not just by size. Catch-all pages that answer `200 OK` for everything are suppressed, while real pages that only look similar are kept.
- **Versions you can trust.** Versions are compared numerically per product (OpenSSL letter releases included). Partial versions, conflicting signals and distribution banners lower the confidence, and low-confidence or unknown versions never produce CVE claims.
- **Honest vulnerability language.** A finding says *potentially affected* and shows the exact NVD configuration or OSV advisory range that matched. Unbounded "all versions" records are ignored, and products whose version string does not identify a release (such as the CLR number in `X-AspNet-Version`) say so instead of guessing.
- **Distribution fixes taken into account.** Distributions fix a CVE without changing the version a server shows. When a banner or an SSH greeting names Debian or Ubuntu, or an Apache banner names Red Hat Enterprise Linux, CentOS, Rocky Linux or AlmaLinux, Findjector checks the distribution's own records: CVEs its package does not have are ruled out, and the rest say whether the fix is missing, possibly installed or not released yet. Other distributions get a backport warning.
- **Front-end libraries matched precisely.** jQuery, Bootstrap, AngularJS, React, Vue, Lodash and other packages are matched against OSV advisories by exact semantic version, which catches advisories NVD does not map to a CPE.
- **WordPress extensions included.** Detected plugins and themes are matched by slug and version against WPVulnerability, without an API key. Extensions the database does not know are reported as not checked, never as clean.
- **Prioritised, not just listed.** Findings are ordered by CISA KEV status, then EPSS, then CVSS, and CVEs the distribution does not list for its package come last, with Exploit-DB references for context only.
- **Evidence-verified exposure checks.** `.git`, `.env`, backups, SQL dumps, `phpinfo()`, actuator endpoints, open Docker, Elasticsearch, Kubernetes node and Jupyter APIs and more are confirmed by content signatures, so soft-404 pages never become findings. Secret values are never written to reports.
- **Hardened by design.** Strict scope, refusal of private, loopback and cloud metadata addresses (rebinding-safe), response and decompression caps, crawler-trap limits, terminal and Markdown/HTML escaping, `#![forbid(unsafe_code)]`, and no panics in non-test code.

## Install

### Prebuilt binaries

Every release ships static Linux binaries (x86_64 and aarch64, musl) and macOS binaries (Intel and Apple silicon) with SHA-256 checksums, a CycloneDX SBOM and Sigstore build provenance. Verify a download before running it:

```sh
gh attestation verify findjector-v0.7.2-x86_64-unknown-linux-musl.tar.gz \
  --repo vodleux/findjector \
  --source-ref refs/tags/v0.7.2 \
  --signer-workflow vodleux/findjector/.github/workflows/release.yml
```

Each release also carries `findjector.rb` (a Homebrew formula) and `PKGBUILD` (for an AUR `findjector-bin` package) with the release checksums already filled in.

### From source

```sh
git clone https://github.com/vodleux/findjector
cd findjector
./install.sh
```

`install.sh` builds a release binary and installs it to `/usr/local/bin/findjector`, asking for `sudo` only if that directory is not writable. Because it lives in a standard system path, both `findjector` and `sudo findjector` work. Findjector itself never needs root. Set `PREFIX` to install somewhere else.

Requires Rust 1.88 or newer.

## Quick start

```sh
findjector update
findjector scan example.com -o reports/
```

`update` downloads the intel cache (CISA KEV, EPSS, Exploit-DB, endoflife.date, and NVD and OSV records for every product Findjector can fingerprint). Data older than 20 hours is downloaded again; `--force` ignores the age.

New CVEs do not need a new Findjector release. When a scan detects software with a known version, it refreshes CISA KEV, EPSS, Exploit-DB and the records for that software under the same rule, so running `update` first is optional. WordPress plugin and theme records are only downloaded by scans, for the extensions they find. `--offline` uses only the local cache.

Without an NVD API key, NVD allows about five requests every 30 seconds, so the first full update takes a few minutes. With a free key it is much faster:

```sh
export FINDJECTOR_NVD_API_KEY=your-key
```

## Usage

```text
findjector scan [OPTIONS] <TARGET>
findjector scan [OPTIONS] --targets-file <FILE>
findjector update [--force] [--source NAME]... [--cpe VENDOR:PRODUCT]...
findjector diff <BEFORE.json> <AFTER.json> [--json] [--fail-on-new]
findjector recheck <REPORT.json>... [--fail-on-new] [--in-place] [-o DIR]
findjector rules list [--rules PATH]...
findjector rules check <PATH>...
```

Common scan options:

| Option | Meaning |
| --- | --- |
| `-o, --output-dir DIR` | Write JSON, Markdown, HTML, SARIF and CSV reports |
| `-T, --targets-file FILE` | Scan every target listed in the file (one per line; `#` starts a skipped line); needs `--output-dir` for reports |
| `--profile quick\|standard\|deep` | Preset budgets for requests, time, discovery rounds and permutations; explicit limits still win |
| `--fail-on low\|medium\|high\|critical` | Exit with code `3` when a finding at or above that level is reported |
| `--jsonl FILE` | Stream one JSON line per finished host, address and target to a new file |
| `--json`, `--markdown`, `--html`, `--sarif`, `--csv FILE` | Write a single format |
| `-w, --wordlist FILE` | Content wordlist (an embedded list is used by default) |
| `--subdomain-wordlist FILE` | Subdomain wordlist |
| `--no-subdomains`, `--no-passive`, `--no-content` | Skip discovery stages (with `--no-subdomains`, an in-scope host the target redirects to is still scanned) |
| `--ports LIST` | Check these ports instead of the built-in list, for example `22,80,8000-8100`, or `all` for every port from 1 to 65535 |
| `--port-rate N` | New connections per second to one address during the port check (default: 10 times `--rate`, so 100) |
| `--no-ports` | Skip the port check |
| `--no-exposure`, `--no-takeover` | Skip exposure or takeover checks |
| `--cookie COOKIES` | Cookies of a logged-in session, or `@FILE`, see [Scanning behind a login](#scanning-behind-a-login) |
| `-H, --header HEADER` | Header of a logged-in session such as `Authorization: Bearer …`, or `@FILE` (repeatable) |
| `--session-host HOST` | Another host of the target that gets the session too (repeatable) |
| `--rules PATH` | Load extra fingerprint rules (file or directory, repeatable) |
| `--resume FILE` | Checkpoint the scan and resume it after an interruption |
| `--offline` | Use only the local intel cache |
| `--rate N`, `--concurrency N`, `--parallel-hosts N` | Politeness controls (defaults: 10 req/s, 4, 2) |
| `--max-depth N`, `--max-requests N`, `--max-minutes N`, `--max-hosts N` | Content-discovery budgets per host; the version and exposure checks after it get the `--max-minutes` limit again; intel downloads during a scan are not counted |
| `--resolver IP[:PORT]` | Use a specific DNS resolver |
| `--allow-private` | Allow loopback and private addresses (lab targets) |
| `--allow-public-suffix` | Allow a target such as `com`, `co.uk`, `github.io` or a single-label name; every host under it is then in scope |
| `--insecure` | Do not verify the target's TLS certificate (recorded in the report) |

Examples:

```sh
findjector scan https://staging.example.com:8443 --no-subdomains --html report.html
findjector scan example.com --rate 25 --concurrency 8 --resume scan.state -o out/
findjector diff out/last-week.json out/today.json --fail-on-new
findjector recheck out/*.json --in-place --fail-on-new
findjector scan -T targets.txt --profile quick --fail-on high -o out/
findjector scan 203.0.113.5 --ports all -o out/
findjector scan https://example.com/account --cookie @cookies.txt -o out/
findjector update --cpe php:php --cpe f5:nginx
```

### Scanning behind a login

Sign in with your browser, open the network tab of its developer tools, pick a request to the site and copy the value of its `Cookie` header into a file. Then give that file to the scan, with the address of a page that needs the login:

```sh
findjector scan https://example.com/account --cookie @cookies.txt -o out/
```

For an API token, use `--header @token.txt` with a line such as `Authorization: Bearer …`. Both options also take the value directly, but then other users of the machine can see it in the process list and it stays in your shell history.

- The normal scan runs first and without the session. Then Findjector crawls the site again with it, starting from the pages it already knows. Wordlist guesses, exposure checks and the port check never use the session.
- The report marks every page found this way: `login only`, `differs` (other content without the login) or `open` (linked only behind the login, but it opens without it).
- The session goes to the host in the target and its `www` name, over HTTPS and on the target's port. `--session-host app.example.com` adds a host. Plain HTTP gets it only when the target is written with `http://`.
- Findjector sends only `GET` requests, submits no form and leaves out addresses that look like an action, such as `/logout`, `/users/7/delete` or links with a one-time token. It cannot recognise every action, and some applications change small things when a page is merely opened. Use a test account with few rights, not an administrator.
- Values of the session, and values the site renews during the scan, are replaced with `[session]` before anything is analysed or written.

`--max-requests` and `--max-minutes` count for each of the two crawls. If the session has expired, makes no difference or ends during the scan, the report says so.

### Checking an old report again

New CVEs are published every day for software that has not changed. `findjector recheck report.json` takes the versions from an earlier JSON report, matches them against current data and shows what is different: new CVEs, CVEs that CISA has added to its exploited list, CVEs that no longer match and products that reached end of life. The target receives no request, so it is quick and can run daily between full scans. It cannot see software that was updated after the scan.

Exit codes: `0` success, `1` error, `2` usage error, `3` findings at or above `--fail-on` (or new findings with `--fail-on-new`), `130` interrupted. After the first Ctrl-C a partial report is still written; a second Ctrl-C exits immediately without one.

## What a scan does

1. **Subdomains.** Certificate transparency (crt.sh and CertSpotter), the Wayback Machine, DNS records of the apex (NS, MX, SOA, SPF and DMARC targets, common SRV services) and CNAME chains, followed by wordlist brute force, permutations of confirmed names and brute force under confirmed sub-zones. Wildcards are detected per zone, and guesses that only match a wildcard are dropped.
2. **Live origins.** HTTPS and HTTP probes with redirect tracking inside scope.
3. **Ports.** Connections to about 110 common ports on every address of the target, at most 100 new connections per second by default. `--profile deep` adds every port up to 1024, and `--ports all` checks all 65,535: about 11 minutes per address, or about 22 when a firewall drops the connections. `--port-rate` changes the pace. Services that greet first are read; Redis, Memcached, ZooKeeper, PostgreSQL, MongoDB, SQL Server, AMQP, Remote Desktop, SMB and VNC get one harmless request each, because they stay silent otherwise. A silent port outside the built-in list that is not a website gets the same requests one after another, so a Redis on port 61234 is still named. Websites on other ports are scanned like the rest unless they show the same page as one already found.
4. **Content.** Crawl (including commented-out links and `Link`, `Content-Location` and `Refresh` headers), `robots.txt`, sitemaps, archived URLs, JavaScript endpoint extraction and wordlist brute force, with per-directory soft-404 calibration, drift recalibration and trap limits. A path in the target is the starting point.
5. **Behind the login.** With `--cookie` or `--header`, a second crawl of the target's own site with the session, and a comparison of every page it finds with the view without it.
6. **Fingerprinting.** Headers, cookies, meta generators, script URLs, page bodies, JavaScript banners and targeted version probes, plus WordPress plugin and theme enumeration (up to 100 per host; exact plugin versions when the session can open the dashboard's plugin list). Several versions of the same JavaScript library on one site are reported separately. Web servers, languages and modules in the same banner (for example Apache, PHP, OpenSSL, mod_perl, Perl, mod_wsgi and Python) are reported separately.
7. **Posture.** HSTS, Content-Security-Policy, framing protection, `nosniff`, CORS, cookie attributes, version disclosure, password forms over plain HTTP, the TLS certificate (names, issuer, expiry) and the favicon hash, all taken from responses the scan already receives plus one favicon request.
8. **Exposures.** Content-verified checks for leaked repositories, environment files, backups, dumps, keys, diagnostics pages, open administration APIs and directory listings.
9. **More hosts.** Host names referenced by the scanned pages, scripts, headers, redirects and certificates are resolved and scanned in further rounds (three by default).
10. **Subdomain takeover.** Dangling CNAMEs and unclaimed-resource pages on 15 hosting providers, reported as candidates only.
11. **Intel.** Exact-version matching against NVD configurations, OSV advisories and WPVulnerability records, checked against the package records of Debian, Ubuntu and Red Hat where a banner names the distribution, and enriched with KEV, EPSS, Exploit-DB references and end-of-life status.
12. **Reports.** JSON (schema version 3), Markdown, self-contained HTML, SARIF 2.1.0 and CSV, plus an optional JSON Lines stream.

## Reading the results

On a terminal, a scan shows one animated status line per stage (subdomain discovery, probing, host scanning with a progress bar, takeover checks, intel) and ends with tables: an overview, subdomains with address, HTTP status, server and title, open ports with the service and its answer, technologies with their versions, vulnerabilities, exposures, takeover candidates, security posture, discovered paths and notable paths with the source that found them. The full detail stays in the report files.

- **Confidence.** `high` means the same exact version was seen in at least two independent places. `medium` means one exact signal or a distribution banner. `low` means a partial version, conflicting versions or no version at all. Only `medium` and `high` versions are matched against CVEs.
- **Potentially affected.** The detected version falls inside a published affected range. Configuration-dependent records list their conditions, including records for a single build such as Windows, and records NVD has not finished analysing are marked.
- **Distro fix** appears when a banner names Debian, Ubuntu, Red Hat Enterprise Linux, CentOS, Rocky Linux or AlmaLinux. `missing`: the detected package does not contain the released fix. `none yet`: the distribution has released no fix. `possible`: the fix was released without changing the visible version, so check the installed package; the report names the version that contains it. On the Red Hat family, where banners never show the package release, `rpm -q --changelog httpd | grep CVE-2024-38474` tells whether a fix is installed. `not listed`: the distribution tracks the package but lists no such CVE for it, which usually means its build is not affected.
- **Open ports.** A service with a question mark is only the usual one for that port: it accepted the connection but did not identify itself. Databases, Remote Desktop, SMB, VNC and Telnet that answer are posture findings, and so are Redis, Memcached, ZooKeeper and VNC servers that answer without a login.
- **Exploit references** come from Exploit-DB and are links only. Findjector never downloads or runs them.
- **Takeover candidates** and **exposures** describe what was observed. Confirm them by hand before you report them.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security model and review](docs/SECURITY-MODEL.md)
- [Fingerprint rule format](docs/RULES.md)
- [Report formats](docs/REPORTS.md)
- [Using Findjector in CI](docs/CI.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Changelog](CHANGELOG.md)

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p hostile-target
cd fuzz && cargo +nightly fuzz run sanitize
```

`hostile-target` is a local HTTP, DNS and service lab full of traps: soft-404s, infinite calendars, redirect loops, decompression bombs, oversized headers, DNS rebinding to cloud metadata, dangling CNAMEs, endless or silent services and terminal escape sequences. The acceptance tests scan it end to end.

## Contributing

Bug reports and feature requests are welcome through GitHub issues. Pull requests are not accepted: Findjector is developed by a single maintainer.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability in Findjector itself.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)

at your option.

---

[findjector.com](https://findjector.com)
