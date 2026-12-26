# Configuration

Findjector reads `~/.config/findjector/config.toml` (or `$XDG_CONFIG_HOME/findjector/config.toml`) if it exists, or the file given with `--config`. Command-line flags override the file. Unknown keys are rejected.

```toml
nvd_api_key = "..."
cache_dir = "/var/cache/findjector"
user_agent = "findjector/0.1 (+https://findjector.com)"

[scan]
rate = 10
port_rate = 100
concurrency = 4
parallel_hosts = 2
max_hosts = 25
max_depth = 2
max_requests_per_host = 2000
max_minutes_per_host = 10

[sources]
crtsh = "https://crt.sh/"
certspotter = "https://api.certspotter.com/v1/issuances"
archive = "https://web.archive.org/cdx/search/cdx"
nvd = "https://services.nvd.nist.gov/rest/json/cves/2.0"
osv = "https://api.osv.dev/v1/query"
kev = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
epss = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
exploitdb = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
eol = "https://endoflife.date/api/v1/products/"
wpvulnerability = "https://www.wpvulnerability.net/"
redhat = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
```

`osv` serves the front-end library advisories, the Debian and Ubuntu package records and the Red Hat advisories. `redhat` serves Red Hat's statement on each CVE.

The KEV default is CISA's official GitHub mirror of the catalog, which CISA keeps in sync with cisa.gov; some networks receive HTTP 403 from cisa.gov itself.

`port_rate` paces the port check: at most that many new connections per second to one address, up to 1000. Without it the port check uses ten times `rate`. `max_hosts` limits how many addresses are checked.

`--profile quick|standard|deep` replaces the request, time and discovery budgets from the file with fixed values; flags such as `--max-requests` still override the profile. A host keeps up to 5,000 URLs, or as many as the request budget when that is higher.

If the file contains an API key, keep it private (`chmod 600`); Findjector warns when other users can read it.

## Environment

| Variable | Meaning |
| --- | --- |
| `FINDJECTOR_NVD_API_KEY` | NVD API key (takes precedence over the file) |
| `FINDJECTOR_CACHE_DIR` | Intel cache directory |
| `NO_COLOR` | Disable coloured output |
| `COLUMNS` | Terminal width used for tables and the status line (detected automatically otherwise) |
| `TERM=dumb` | Plain progress lines instead of the animated status line |

Source URLs must use HTTPS. `allow_local = true` under `[sources]` permits `http` and local addresses, which is only meant for mirrors and tests.
