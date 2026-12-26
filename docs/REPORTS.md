# Reports

Every scan prints a summary to standard output and can write five formats. Use `-o DIR` to write them all with the name `findjector-<target>.<ext>`. With `--jsonl FILE`, a JSON Lines stream is also written while the scan runs.

| Format | Flag | Use |
| --- | --- | --- |
| JSON | `--json` | Complete data, input for `findjector diff`, `findjector recheck` and automation |
| Markdown | `--markdown` | Reading and pasting into tickets |
| HTML | `--html` | Self-contained report, dark theme, no scripts |
| SARIF 2.1.0 | `--sarif` | GitHub code scanning and other SARIF viewers |
| CSV | `--csv` | Spreadsheets (one row per address, open port, technology, CVE, exposure, posture finding, content item and takeover candidate) |
| JSON Lines | `--jsonl` | Streaming: `host` events as hosts finish, then `ports`, `findings` and `target` events per target |

## JSON schema (version 3)

Top level:

| Field | Description |
| --- | --- |
| `schema_version` | `3`; `diff` and `recheck` also read version 2 reports |
| `tool` | Name and version |
| `target`, `started_at`, `finished_at`, `duration_seconds`, `interrupted` | Run metadata |
| `rechecked_at` | Only in reports written by `findjector recheck`: when the vulnerability data was matched again |
| `settings` | Limits and stages used |
| `intel_sources` | Availability, age and staleness of each intel source |
| `subdomains` | `records` (name, sources, addresses, CNAME chain, wildcard and live flags), `wildcard`, `takeovers` |

Subdomain `sources` say how a name was found: `target`, `crt_sh`, `cert_spotter`, `archive` (Wayback Machine), `dns` (NS, MX, SOA, SPF, DMARC or SRV records), `cname` (another record's CNAME chain), `certificate` (a TLS certificate seen during the scan), `http` (referenced by a scanned page, script, header or redirect), `permutation` and `wordlist`. Names that only come from `permutation` or `wordlist` are dropped when they match a wildcard; when random names share no address, `wildcard.rotating` is `true` and every such name is dropped; names from `http`, `certificate`, `permutation` or `wordlist` are dropped when they do not resolve.
| `ports` | One entry per address of the target, see [Ports](#ports) |
| `hosts` | One entry per live origin |
| `notes` | Warnings and information from every stage |
| `summary` | Counts and edge services. Technologies, versions, CVEs and end-of-life products are counted once per product version, however many hosts run it; paths, posture findings and exposures are counted per host |

Each host contains `content` (URL, status, kind, length, sources, reason for keeping it), `technologies`, `exposures`, `posture` (check, title, severity, URL, evidence), `tls` (subject, issuer, certificate names, validity dates, days remaining), `favicon_hash` (the Shodan `http.favicon.hash` value), `javascript` (endpoints, published source maps, masked secrets) and request statistics.

Content `sources` are `seed`, `crawl`, `redirect`, `robots`, `sitemap`, `script` (JavaScript endpoints), `header` (`Link`, `Content-Location` or `Refresh`), `comment` (a link inside an HTML comment), `archive` (Wayback Machine), `fingerprint`, `wordlist` and `learned`.

Posture findings never contain cookie values or other secrets; cookies are named, with the missing attributes. Cookies that are being deleted (empty value, `Max-Age=0` or an expiry in 1970) are not reported. A Content-Security-Policy delivered in a `<meta http-equiv>` tag counts for script checks but not for framing, because browsers ignore `frame-ancestors` there.

Pages from a crawl with a session carry `access`: `login_only` (without the session there is no page), `differs` (without it the page has other content), `open` (linked only behind the login, but the same without it) or `unchecked`. Such a record describes the page as the signed-in user sees it, and its `reason` names the status without the session. `settings.session` lists the names of the cookies and headers and where they were sent, never their values. Compare such a report with one that used a session too; otherwise `findjector diff` lists every page behind the login as added or removed.

The `sources` of a content record list every discovery method that reached the URL before the host's budget ran out, so they can differ between two scans of the same host. `findjector diff` compares records by URL and status, not by their sources.

Each technology contains its version, `confidence` and the reason for it, every signal that supported it (kind, URL, evidence), the CPE, lifecycle data (`end_of_life`, latest release in the cycle, whether the detected version is behind it) and `findings`.

`cves_checked` is `false` when a technology was not matched against CVE data, for example because its version is unknown; tables show such software as "not checked".

## Ports

Each entry in `ports` is one address:

| Field | Description |
| --- | --- |
| `address`, `names` | The address and the host names that resolve to it |
| `skipped` | Only when the address was not checked: the reason |
| `ports_checked`, `closed`, `unanswered` | How many ports were tried, refused the connection, or did not answer (usually a firewall) |
| `answers_everywhere` | `true` when even random ports accept connections; then only services that identified themselves are listed |
| `services` | One entry per open port |

Each service has its `endpoint` (such as `ssh://example.com:22`), `host`, `port`, `service`, `confirmed` (`false` when the name is only the usual service of that port), `encrypted`, the `greeting`, a `remark` (the title of the website, the site it repeats, or why it could not be scanned), the `web` origins scanned on that port, `technologies`, `posture` and `tls`. Technologies and posture findings have the same form as those of a host. `settings.ports` lists the ports that were checked.

## Findings

Each finding contains the CVE identifier (or the OSV advisory identifier, or a `WPV-` identifier derived from the WPVulnerability record, when there is no CVE), a statement, the summary, CVSS, CISA KEV data, EPSS, Exploit-DB references, the exact NVD configuration and range, the OSV advisory or the WPVulnerability range that matched, and caveats. CVSS for OSV advisories is computed from their CVSS 3.x vector.

When a banner names Debian, Ubuntu, Red Hat Enterprise Linux, CentOS, Rocky Linux or AlmaLinux and the version belongs to one of their releases, the technology has a `package` object: `distribution`, `name`, the possible `releases`, the exact `installed` version if the banner shows it, and `ruled_out`, the CVEs the distribution's records exclude with the reason. Each remaining finding then has `package_fix`:

| `status` | Meaning |
| --- | --- |
| `unpatched` | The detected package does not contain the fix |
| `undetermined` | A package update may already have fixed it |
| `not_listed` | The distribution tracks the package but does not list this CVE for it |

`package_fix.releases` gives the details per release: `state` (`unfixed`, `perhaps_fixed`, `fixed`, `not_affected`, `no_record`), `fixed_in`, and `paid` when the fix needs Ubuntu Pro or a Red Hat extended support subscription. On the Red Hat family `release` is the major version, with the module stream when there is one (`8 php:7.4`), and `fixed_in` is the number of Red Hat's package; a rebuild has the same version and release, but another build number in module packages. A `perhaps_fixed` entry whose `fixed_in` has no release number means that Red Hat calls the newest version it ships not affected, while an older one was detected. `summary.ruled_out_cves` counts the excluded CVEs. In SARIF, `not_listed` findings have the level `note`.

A site can load several versions of one JavaScript library; each version is then a separate entry in `technologies`.

## Diff

```sh
findjector diff old.json new.json
findjector diff old.json new.json --json
findjector diff old.json new.json --fail-on-new
```

The diff lists added and removed subdomains, live hosts, open ports (only ports that both scans checked), content, technologies, CVE findings, exposures, posture findings and takeover candidates, plus version changes for the same product on the same host and CVEs that are now listed in CISA KEV. With `--fail-on-new` it exits with code `3` when the newer report adds a CVE finding, a KEV listing, exposure, posture finding, takeover candidate or open port.

## Recheck

```sh
findjector recheck report.json
findjector recheck report.json -o reports/ --fail-on-new
findjector recheck report.json --offline
findjector recheck reports/*.json --in-place --fail-on-new
```

A recheck takes each product and version from the report, refreshes outdated vulnerability data as a scan does and matches again. Everything the scan observed (hosts, paths, versions, exposures) is copied unchanged, and `started_at` still names the scan. Reports written with `-o` are named `findjector-<target>-recheck.<ext>`, so the original is kept. `--in-place` replaces the JSON report itself instead, which makes the next recheck list only later changes; see [CI.md](CI.md) for a daily recheck. Several reports can be given at once. A report that cannot be read is an error, and the others are still rechecked.

When the data for a product cannot be loaded, or only part of it is available, its earlier results are kept and a warning names the product. Findings are never dropped for lack of data. Products from custom rules need the same `--rules` as the scan.

## JSON Lines events

```json
{"event":"host","target":"example.com","host":{"origin":"https://www.example.com/", "...": "..."}}
{"event":"findings","target":"example.com","origin":"https://www.example.com/","technologies":["..."]}
{"event":"target","target":"example.com","interrupted":false,"summary":{"...": "..."},"subdomains":{"...": "..."}}
```

The file must not exist when the scan starts; Findjector creates it with owner-only permissions. CVE matching happens after every host has been scanned, so `host` events carry technologies and versions without findings, and one `findings` event per host follows with the matched CVEs before the `target` event.
