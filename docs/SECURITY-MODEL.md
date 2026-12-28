# Security model and review

Findjector talks to systems that may be hostile. This document lists what it defends against, how, and what remains the operator's responsibility.

## Trust boundaries

| Input | Trust | Handling |
| --- | --- | --- |
| Target responses (headers, bodies, redirects, DNS) | Hostile | Size caps, scope checks, sanitisation, linear-time parsing |
| Service greetings and replies | Hostile | At most 4 KiB and a few seconds per port, bounds-checked parsers, sanitisation |
| Passive sources (crt.sh, CertSpotter, Wayback Machine) | Untrusted data | Names and archived URLs filtered to the target scope; names validated as hostnames |
| Intel feeds (NVD, OSV, KEV, EPSS, Exploit-DB, endoflife.date, WPVulnerability, Debian, Ubuntu and Red Hat package records) | Untrusted data from fixed HTTPS endpoints | TLS always verified, size caps, schema validation, CVE identifier validation |
| Reports and checkpoints read back (`diff`, `recheck`, `--resume`) | Untrusted files | Size caps, schema version check, every text field re-sanitised, links rebuilt from validated identifiers |
| Session (`--cookie`, `--header`) | Secret of the operator | Sent only to the origins it belongs to, hidden in every response before analysis, never logged, saved in a checkpoint or reported |
| External rule files (`--rules`) | Operator supplied | Strict schema, compiled-size limits, same-origin probe paths only |
| Config file and environment | Operator supplied | Unknown keys rejected, values bounded, API key never logged |

## Network safety

- **Scope.** A domain target covers the domain and its subdomains; an address target covers only that address. A target that is itself a public suffix (`com`, `co.uk`, `github.io`) or a single-label name is refused unless `--allow-public-suffix` is given, because its subdomains belong to other owners. Web requests are limited to ports 80, 443, the port given in the target and, for a single host, ports on which the port check found a website. Every request and every redirect hop is checked against scope before it is sent.
- **Address policy.** Loopback, private, link-local, reserved and unroutable addresses are refused unless `--allow-private` is given. An address given explicitly as the target is always allowed, because the operator named it. Only `2000::/3` counts as public IPv6, without its documentation and protocol ranges. Cloud metadata addresses (169.254.169.254, 169.254.170.2, 169.254.170.23, 169.254.42.42, 100.100.100.200, 192.0.0.192, 168.63.129.16, fd00:ec2::254, fd00:ec2::23, fd20:ce::254, fd00:42::42) are refused even then, unless the target itself is that address. IPv4-mapped, IPv4-translated, IPv4-compatible, NAT64, 6to4 and Teredo IPv6 forms are unwrapped before classification.
- **DNS rebinding.** Name resolution goes through a guarded resolver inside the HTTP client. The addresses the connection actually uses are the ones that passed the policy check, so a second DNS answer cannot redirect a request.
- **Redirects** are followed manually, at most five hops, with loop detection.
- **Limits.** Connect, read and total timeouts; at most 100 response headers and 64 KiB of header data; 2 MiB of raw body and 4 MiB after decompression; `br` and unknown encodings are not decoded.
- **Politeness.** Per-host rate limit and concurrency, adaptive slowdown on 429, 503, 502 and 504, `Retry-After` honoured up to 30 seconds, and a host is abandoned after repeated failures. The port check opens at most 100 new connections per second to one address by default and 128 at a time.
- **TLS.** rustls with certificate verification. `--insecure` disables verification for the target only, prints a warning and is recorded in the report. Intel sources always verify.
- **Port check.** Connections go only to addresses that in-scope names resolved to and that pass the address policy; the address that was checked is the one that is connected to. Addresses of CDNs, website builders, app platforms and other parties are left out, see [ARCHITECTURE.md](ARCHITECTURE.md#port-check). Findjector never sends a user name, a password or a command that changes anything. Services that do not greet first receive one fixed request: `INFO server` (Redis), `version` (Memcached), `srvr` (ZooKeeper), the TLS question of PostgreSQL, `buildInfo` (MongoDB), the pre-login packet of SQL Server, and the opening packet of AMQP, Remote Desktop, SMB and VNC. Ports without a known service receive a TLS handshake and an HTTP `GET`. When such a port answers neither, it receives the fixed requests above (without SMB and VNC) one after another, each on its own connection. Ports of printers and industrial control systems (102, 502, 515, 789, 1911, 1962, 2404, 4911, 5094, 9100 to 9107, 9600, 20000, 44818, 47808) are never written to.
- **TLS on service ports.** To read a mail or FTP greeting behind TLS, the certificate is recorded but not verified: nothing confidential is sent, and the greeting is treated as hostile either way. Websites on other ports are verified like every other site.
- **Methods.** The HTTP client used for targets sends only `GET` requests; it refuses `POST` by construction. The intel client may send `POST` with a JSON body, only to the configured OSV endpoint.
- **Session.** `--cookie` and `--header` are sent only to the scheme, host and port of the target, to its `www` counterpart and to every `--session-host`, all of which must be in scope. Subdomains, other ports, plain HTTP (unless the target is written with `http://`), redirect targets elsewhere and intel sources never receive them. Headers that control the connection, such as `Host` or `Transfer-Encoding`, are refused.
- **Requests with a session.** Only `GET`, no forms, no wordlist, and no address that looks like an action: words such as `logout`, `delete` or `revoke` anywhere in the path or query, words such as `clear`, `run` or `publish` at its end, common words of other languages with or without accents, parameters that carry a one-time token, and scripts known to act when they are opened. This is a filter on names. An application that changes data on `GET` under a neutral name is not protected by it.
- **Discovered names.** Host names found in page text, scripts, headers, redirects and certificates go through the same scope check and address policy as everything else. They are resolved before anything is fetched from them, names that do not resolve are dropped, and the total number of hosts stays under `--max-hosts`.
- **Certificates.** The peer certificate is parsed by a small bounded DER reader (at most 64 KiB, at most 500 names, no recursion) only to report names, issuer and validity; it plays no part in TLS verification, which rustls performs.

- **Third-party lookups.** Scans and rechecks name the detected products to the intel sources. For WordPress this includes the slug of every plugin and theme found with a version, which goes to WPVulnerability, and for Debian and Ubuntu the package name, which goes to OSV without its version. `--offline` sends nothing.
- **Recheck.** `findjector recheck` builds no client for the target. A report can only select products the rules know and WordPress slugs made of safe characters, and at most 1,000 extensions are looked up in one run.

## Output safety

- Text read back from reports and checkpoints is cleaned field by field, and anything printed to the terminal is filtered again.
- All target-derived text passes through `SafeText`: ANSI and C1 escape sequences, OSC hyperlinks and titles, control characters, bidirectional overrides and zero-width characters are removed, length is capped, and common secrets (private keys, JWTs, cloud and service tokens, values assigned to names such as `DB_PASSWORD`, passwords in addresses) are masked. Secrets are recognised by their form or by the name next to them; a short random value without either, such as `/reset/Zx81kQ`, is shown.
- The values of a session, and the values the site sets in their place, are replaced with `[session]` in response headers and bodies before they are analysed. Values shorter than eight characters are not treated as secret. A site can still show other private data behind a login, such as names in page titles.
- URLs in reports have credentials removed, query values with a sensitive name masked, and secrets in the path and in other query values masked. A masked value shows at most a quarter of its characters.
- Markdown output escapes markup and renders target URLs as code spans; links are only generated for validated CVE and Exploit-DB identifiers, and web and email addresses in other text are written so that a renderer does not turn them into links.
- The HTML report contains no JavaScript, loads nothing external, and sets `default-src 'none'`; target URLs are shown as text, not links.
- CSV cells that start with `=`, `+`, `-`, `@`, tab, carriage return, `|` or `%` are prefixed so spreadsheets do not treat them as formulas.
- Exposure checks record what was found, never the content: `.env` findings list variable names only, password and key files report counts and headers only.
- Reports, checkpoints and cache files are written atomically with owner-only permissions. Directories Findjector creates are private; an existing output directory, or a shared directory used as the cache, keeps its permissions.

## Code safety

- `#![forbid(unsafe_code)]` in every crate.
- Clippy denies `unwrap`, `expect`, `panic`, indexing and slicing, unchecked arithmetic and lossy casts outside tests; the release profile keeps overflow checks.
- Regular expressions use the `regex` crate (no backtracking) with compiled-size limits.
- No subprocesses and no dynamic code loading.
- Fuzz targets cover sanitisation, version and CPE parsing, HTML analysis, decompression, robots/sitemap/JavaScript parsing, service greetings, sessions, intel feed parsing, rule files and report rendering.

## Review notes for this release

These issues were found and fixed while preparing the release:

| Area | Problem | Fix |
| --- | --- | --- |
| Intel sources | `--insecure` also disabled TLS verification for intel downloads | Intel clients always verify certificates |
| NVD parsing | Field names did not match the API, so status, scores and totals were silently empty | Fields mapped to the API's camelCase names; tests use real payload shapes |
| Exploit-DB | Columns were read by fixed position and were off by one | Columns located by header name |
| EPSS | The feed redirects to a dated file and decompression was unbounded | Redirects followed inside scope; decompression capped |
| End-of-life | Release cycles matched by string prefix (`8.1` matched `8.10`) | Cycles matched by version components |
| WordPress | Soft-404 calibration names were reported as plugins | Slugs only taken from successful responses and page links |
| CPE parsing | Control characters were accepted (found by fuzzing) | Only printable ASCII is accepted |
| Reports | Exploit links read back from a JSON file could carry a `javascript:` URL | Links rebuilt from numeric identifiers |
| Repository | A license expression had been declared in `deny.toml` before a license was chosen | Removed; private crates are ignored by the license check |
| Reports read back | 21 plain text fields (product names, check identifiers, statements, addresses and others) were not cleaned when a JSON report or checkpoint was loaded, so a crafted file could send terminal escape sequences through `findjector diff` or into regenerated reports | Every text field is cleaned on load, and raw terminal output is filtered as well; a regression test poisons every field |
| Sanitising | Spaces inserted between words did not count towards the length limit, so cleaned text could reach almost twice the limit (found by fuzzing) | Spaces count towards the limit |
| Markdown | Target URLs could be auto-linked by Markdown viewers | Target URLs are rendered as code spans |
| CSV | Formula prefixes after leading spaces were not neutralised | Leading spaces are skipped before the check |
| Cancellation | Version probes, WordPress enumeration and exposure checks kept sending requests after Ctrl-C | All three stop when the scan is cancelled |

A second review focused on correctness under hostile or unusual targets:

| Area | Problem | Fix |
| --- | --- | --- |
| Soft-404 calibration | Calibration probes answered with 429 or 503 were stored as the baseline, so every catch-all page afterwards looked different and was reported | Throttled probes are discarded; a directory without a usable baseline is not brute forced |
| Rate limiting | Throttled requests counted as host failures, so a WAF that limits random paths stopped content discovery before the start page was fetched; throttled real paths were dropped silently | Throttling and connection failures are tracked separately, throttled fetches are retried once, and the report notes how many requests were limited |
| Speculative requests | `/robots.txt` and `/sitemap.xml` were kept as found when a directory had no baseline, even when the server returned a catch-all page | Both are kept only when their content is a real robots file or sitemap |
| Fingerprinting | Catch-all pages that echo the requested path made Findjector's own requests match signatures (for example WordPress paths), and calibration names such as `random.php` triggered URL rules | The echoed path is removed before body rules run, and URL rules only apply to confirmed content |
| HTML parsing | Attribute values were not entity-decoded, so `href="/a?x=1&amp;y=2"` was crawled as a different URL | Named and numeric character references are decoded |
| Version confidence | FIPS and several enterprise distribution banners were not recognised as distribution packages | Added FIPS, Rocky, AlmaLinux, Oracle Linux and Amazon markers |
| Intel freshness | Refreshing one NVD product marked the whole NVD cache fresh, so other products were never refreshed | Freshness is tracked per product file for NVD and endoflife.date; scans refresh stale files on demand |

A third pass covered file ownership, takeover checks and address classification:

| Area | Problem | Fix |
| --- | --- | --- |
| `sudo findjector` | On systems where sudo keeps `HOME` (macOS by default), the cache and reports were created as root inside the user's home, so later runs without sudo failed with permission errors | When run through sudo, files and directories created inside a directory owned by the invoking user are handed back to that user; nothing is changed in directories owned by root |
| Takeover checks | A CNAME target that exists but has no address records was treated as unregistered, and only the first CNAME hop was checked | Only NXDOMAIN counts as dangling, and the whole CNAME chain (up to eight hops) is followed before the service is identified |
| Address policy | IPv6 site-local (`fec0::/10`), local-use NAT64 (`64:ff9b:1::/48`) and discard-only (`100::/64`) addresses were treated as public | They are classified as private, by their embedded IPv4 address, and reserved |

A fourth pass covered the build, release pipeline and code structure:

| Area | Problem | Fix |
| --- | --- | --- |
| CI toolchains | `rust-toolchain.toml` overrides the toolchain installed by the workflow, so the MSRV job silently ran on stable and the fuzz jobs could not use nightly | Every cargo call in CI names its toolchain explicitly (`cargo +1.88`, `cargo +nightly`); the MSRV job now also checks tests |
| Release workflow | The release command contained an unquoted `: ` and the file was not valid YAML; the Intel macOS job used the retired `macos-13` image | The command is a block script; Intel macOS builds on `macos-15-intel` |
| Actions supply chain | Third-party actions were referenced by mutable tags and CI tools were installed at whatever version was latest | Every action is pinned to a full commit SHA, `cargo install` versions are pinned, Dependabot waits seven days before proposing an update and also watches the fuzz lockfile |
| Workflow hardening | Jobs had no time limit and matrix values were expanded inside shell scripts | Every job has `timeout-minutes`; matrix values reach scripts only through environment variables |
| Checkpoints | A checkpoint was marked complete even when writing the reports failed, so `--resume` started over and lost the scan | The checkpoint is marked complete only after every report is written |
| Interrupts | After Ctrl-C there was no feedback and no way to stop a slow shutdown | The first Ctrl-C prints what is happening; a second one exits immediately with code 130 |
| Code structure | Dead functions and messages, a 300-line scan function, duplicated settings loading and unneeded Tokio features | Dead code removed, the scan split into phases, settings loading shared, Tokio features reduced to what is used, fat LTO for a smaller binary |

A fifth review was an independent audit with mutation testing (`cargo-mutants`) and an extended lint pass:

| Area | Problem | Fix |
| --- | --- | --- |
| Scope | A public suffix target (`com`, `co.uk`) put every registrable domain under it in scope | Such targets are refused unless `--allow-public-suffix` is given; the check uses the Public Suffix List |
| Takeover checks | The registrable domain was taken as the last two labels, so dangling CNAMEs under `.com.tr` or `.co.uk` were treated as the same owner | The Public Suffix List decides the registrable domain |
| Address policy | IPv4-translated addresses (`::ffff:0:a.b.c.d`), Teredo addresses and the 6to4 relay range were treated as public | They are classified by their embedded IPv4 address, and `192.88.99.0/24` is reserved |
| NVD matching | Node operators (`AND`), negated nodes, same-product platform entries and ranges on exact versions were ignored, so some records matched without their conditions | Configurations are evaluated as three-valued logic: the detected product is true or false, other products become stated conditions, negated nodes become "not" conditions, and a record that cannot apply is dropped |
| NVD download | A product with more records than the page cap was stored as complete and treated as fresh for 14 days | An incomplete download is reported as an error and the cache file is left unchanged |
| Intel age | The age of NVD and endoflife.date data came from the last update of any product | The age shown is that of the oldest cached product file |
| Wildcard DNS | Wordlist names were suppressed when their CNAME matched a probe's CNAME or their address appeared in any probe | Only addresses shared by every probe count, and a wildcard is declared only when every probe resolves |
| Soft-404 | 400 and 500 responses were never reported even when they differed from the directory baseline | They are judged against the baseline; 429, 502, 503 and 504 are retried once and then treated as failed |
| Version confidence | RHEL 10 (`el10`), `OracleLinux`, `openSUSE`, SLES, Fedora and Amazon Linux 2023 package markers were not recognised | The distribution pattern covers them |
| Secret masking | 40-character hex digests (Git and SHA hashes) were masked as tokens, while tokens in URL paths and query keys such as `api-key` or `refresh_token` were not | Pure hex digests are left alone; URL paths are masked and query keys are normalised before matching |
| CSV | Full-width and other look-alike formula characters were not neutralised | They are prefixed like their ASCII counterparts |
| File system | Ownership hand-back used path-based `lchown`; existing cache directories kept loose permissions; FIFOs could block reads | Hand-back uses `fchown` on descriptors verified against `lstat`; existing directories are tightened to 0700 through a verified descriptor and symlinks are not followed; only regular files are read |
| Cancellation | Ctrl-C did not interrupt a throttle pause, a `Retry-After` wait, an HTTP request in flight or on-demand intel downloads | One cancellation signal interrupts all of them |
| Install | `install.sh` ignored `CARGO_TARGET_DIR` and Cargo configuration | The target directory is read from `cargo metadata` |
| Tests | Mutation testing showed untested branches in scope, sanitisation, matching, decoding, soft-404 and file handling | Tests were added for each surviving mutant that changed behaviour |

A sixth review checked release readiness and the release pipeline:

| Area | Problem | Fix |
| --- | --- | --- |
| Release binaries | Linux binaries were linked against the runner's glibc, so they needed glibc 2.38 or newer and failed on older distributions | Linux releases are built for musl and statically linked; CI builds both musl targets on every push and checks that the result is static |
| SBOM | The SBOM attestation named the SBOM file itself as its subject, so it could not be verified against a release archive | The SBOM is attested to every release archive |
| Actions | `actions/attest-sbom` is deprecated, and toolchains came from a third-party action | Both attestations use `actions/attest`; toolchains are installed with the runner's `rustup` |
| CLI help | `findjector diff --help` listed `AFTER` before `BEFORE`, and global options were mixed into subcommand options | Arguments and options are listed in a fixed order, covered by a test |
| Install | `install.sh` asked for `sudo` when the install directory did not exist yet, even under a writable prefix | It creates the directory without `sudo` when it can |
| File system | A cache or output directory that was itself a symbolic link was accepted, so its permissions were left alone but files were written to wherever it pointed, including as root under `sudo` | A directory given as a symbolic link is refused with an error naming the problem; symbolic links higher up the path, such as a linked `~/.cache`, still work |
| Release verification | The documented `gh attestation verify` command did not tie a download to a release tag or to the release workflow | The command checks `--source-ref` and `--signer-workflow` |

A seventh review followed the move to wordlist-independent discovery, posture checks and OSV matching:

| Area | Problem | Fix |
| --- | --- | --- |
| Fingerprinting | When a presence-only rule and a versioned rule of the same product matched the same text, the second hit was dropped as a duplicate and the version was lost (for example `TYPO3 8.7 CMS`) | A duplicate hit now upgrades the earlier one with its version |
| OSV matching | Ranges with versions the comparator could not parse (Python's `1.7c3`) lost their `fixed` event and became open-ended, so old advisories matched current releases | A range with an unparseable event is ignored; PEP 440 `c` releases are read as release candidates |
| File reads | A file could be replaced between the regular-file check and the open | The opened descriptor is checked again |
| Host extraction | The host-name pattern was case-insensitive in Unicode mode, so look-alike characters such as the Kelvin sign could match ASCII letters | The pattern matches ASCII only |

An eighth review read every module again before 0.3.0:

| Area | Problem | Fix |
| --- | --- | --- |
| File system | `--output-dir /tmp` or a shared cache directory was tightened to 0700, which broke it for other users when Findjector ran as root | Existing output directories keep their permissions, and shared directories are recognised before the cache is tightened |
| Address policy | Some cloud metadata addresses were missing, and IPv6 space that is not globally routable counted as public | The list covers the documented addresses of the large providers; only `2000::/3` is public |
| Crawler traps | Bookkeeping for trap detection grew without a limit on sites that generate endless links | It is capped in proportion to the URL budget |
| Host cap | Hosts were cut alphabetically, so a domain with many subdomains could lose the target itself | The target and its `www` name come first |
| Throttling | A later overload answer could shorten a pause the server had asked for | The longer pause wins |
| Wildcard DNS | A wildcard with rotating addresses was not recognised | Every probe address counts, and a zone without a stable address drops all pure guesses |
| Report files | Names cut at 80 characters could collide and overwrite an earlier report | Long names carry a hash of the full name |
| Intel age | A cache file dated in the future stayed fresh | Timestamps more than an hour ahead are ignored |

A ninth review covered scans with a session before 0.6.0, with WordPress and Django as test applications whose databases were compared before and after the scan:

| Area | Problem | Fix |
| --- | --- | --- |
| Hiding the session | A value was missed when only some of its characters were percent-encoded, as in a link path | Values are matched character by character in every spelling; a property test mixes them at random |
| Hiding the session | Fuzzing found a value with a long run of backslashes that was shown, because only four ways to read the text were followed at a time | Every way is followed, and a text that would take too long is replaced as a whole |
| Links that act | WordPress creates a draft when the editor is opened and locks the post for others, and hides its welcome panel through a plain link | Editor screens and such links are left out |
| Sign-in pages | WordPress starts another session when a signed-in user opens the login page | Sign-in pages are not opened with the session |
| Page labels | Public feeds counted as pages that open without a login although they are only linked behind it | A page counts only when it was reached through a page that needs the login |

A tenth review covered the Red Hat package records before 0.7.0. Apache packages of CentOS 7, Rocky Linux 8, 9.1 and 10 and Red Hat Enterprise Linux 9 were installed and scanned, together with banners of 19 other version combinations. All 405 CVEs that were ruled out agree with the VEX documents that Red Hat publishes separately, and the version ordering agrees with `rpm` in 120,000 comparisons.

| Area | Problem | Fix |
| --- | --- | --- |
| Module advisories | An advisory for a module names every package in it, also those it did not change, so a fix for `mod_http2` looked like a fix for Apache | A repeated build is not a fix; the CVE stays without a verdict |
| Rebuilds | Fixes for extended support were offered to CentOS and Rocky Linux, which never receive them | Such a CVE counts as unpatched there |
| Recheck | With incomplete data, CVEs that the package records had ruled out came back from the earlier report | The exclusion wins |

An eleventh review covered the published 0.7.1 before 0.7.2:

| Area | Problem | Fix |
| --- | --- | --- |
| Secret masking | Only exact, short names were known, so signed links, path session identifiers, `DB_PASSWORD` and JSON values were shown, and a token at the length limit was cut before it was masked | Names match by part and ending, quoted values and passwords in addresses are recognised, and masking comes before cutting |
| Links that act | Accented and non-Latin words were compared letter by letter, so `/çıkış` ended the session that `/cikis` kept | Letters are compared without accents, and more languages are listed |
| Address policy | In the local NAT64 range only the last 32 bits were read | The whole range is private, and metadata addresses are found in every position |
| Markdown report | Addresses in page titles became links | They are written so that they stay text |
| Time limit | `--max-minutes` did not cover the version and exposure checks | They get the same limit |

## Operator responsibilities

- Only scan systems you are authorised to test. A domain target includes every subdomain, and some subdomains may point to third-party infrastructure.
- The port check reaches the whole server. On shared hosting it belongs to the hosting provider; use `--no-ports` unless the provider allows it. Connections to many ports can trigger alerts or a temporary block of your address.
- A session lets Findjector open whatever that user can open. Use an account made for the scan with few rights, sign it out afterwards, and pass the session as `@FILE`: a value on the command line is visible in the process list and stays in the shell history.
- `--allow-private` lets Findjector reach internal networks from the machine it runs on. Use it only for lab targets.
- Reports describe a target's weaknesses. Store and share them accordingly.
- Package records of a distribution can remove CVEs from the findings. The removed CVEs are listed in the report with the reason, so you can check them.
- The intel cache decides which CVEs are reported. Protect the cache directory from other users (it is created with mode 0700).
