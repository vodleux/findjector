# Fingerprint rules

Findjector's built-in fingerprints live in `crates/findjector/rules/*.toml` and are compiled into the binary. You can add your own with `--rules FILE` or `--rules DIRECTORY` (every `.toml` file in it is loaded). External files use exactly the same format and the same validation as the built-in ones.

Check a file without scanning:

```sh
findjector rules check my-rules.toml
findjector rules list --rules my-rules/
```

## Products

```toml
[[product]]
id = "acme_portal"
name = "Acme Portal"
category = "application"
cpe = ["acme:portal"]
osv = ["npm:acme-portal-client"]
eol = "acme-portal"
source_package = "acme-portal"
hosted = false
scheme = "generic"
exact_components = 3
```

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Lowercase letters, digits, `-` and `_`; must be unique across all files |
| `name` | yes | Display name |
| `category` | yes | Free-form identifier; `cdn` and `waf` are shown as edge services |
| `cpe` | no | NVD `vendor:product` pairs used for CVE matching |
| `osv` | no | OSV `ecosystem:package` pairs (ecosystems: `npm`, `PyPI`, `Packagist`, `RubyGems`, `Maven`, `Go`, `NuGet`, `crates.io`) matched by exact version |
| `version_note` | no | Up to 300 characters shown instead of a CVE result when the product has no CPE or OSV mapping, for example to explain that its version string cannot be matched |
| `eol` | no | endoflife.date product slug |
| `source_package` | no | Debian and Ubuntu source package, or a list of up to four, used when a banner names one of them; `{major}` and `{minor}` are replaced from the version (`php{major}.{minor}`) |
| `rpm_package` | no | Package name on Red Hat Enterprise Linux and its rebuilds, used when the Apache banner names one of them |
| `hosted` | no | `true` for an edge service that answers from its own machines, such as a CDN. Addresses whose responses match one of its header or cookie rules are left out of the port check |
| `scheme` | no | `generic` (default) or `openssl` for letter releases such as `1.0.2k` |
| `exact_components` | no | Number of numeric components a version needs before it is matched against CVEs (1 to 4, default 3) |

## Rules

```toml
[[rule]]
product = "acme_portal"
kind = "header"
key = "x-acme-version"
pattern = '^(\d+\.\d+\.\d+)$'
version = 1
```

| `kind` | Matched against |
| --- | --- |
| `header` | The value of the header named by `key` (required) |
| `cookie` | Cookie names from `Set-Cookie` |
| `meta` | `<meta name="generator">` content |
| `body` | The first 512 KiB of HTML and text responses |
| `script` | Absolute URLs of scripts and stylesheets referenced by pages |
| `url` | The path of successful responses |
| `javascript` | The first 512 KiB of JavaScript and CSS responses |
| `greeting` | What a service on an open port answered. `key` is the service (required): `ssh`, `ftp`, `smtp`, `pop3`, `imap`, `sieve`, `mysql`, `redis`, `memcached`, `mongodb`, `mssql`, `amqp`, `activemq`, `zookeeper`, `rsync` or `vnc` |

`version` is the number of the capture group that holds the version. Leave it out for presence-only rules.

## Version probes

```toml
[[probe]]
product = "acme_portal"
path = "/api/version"
pattern = '"version"\s*:\s*"(\d+\.\d+\.\d+)"'
version = 1
when = "detected"
```

A probe is a single GET request to a fixed path on the same origin. `when = "detected"` (default) runs it only if the product was already seen through another rule. `when = "always"` runs it on every origin; use it sparingly. Probe responses only count when the status is 200 and the pattern matches, so soft-404 pages are ignored.

## Limits

Patterns use Rust's `regex` crate, which runs in linear time and has no backtracking. Patterns are limited to 512 bytes and to 2 MiB of compiled size. A file may hold up to 4000 entries and be up to 1 MiB, and at most 64 files are loaded. Probe paths must be absolute, must stay on the scanned origin and must not contain `..`. Unknown fields are rejected.
